"""`UserTokenVerifier.verify(token, max_age_s=)`, `User.iat` and `LocalIssuer.token(iat=)`: new in 0.5.0."""

import dataclasses
import time
import typing
from typing import Any

import pytest

from warden.testing import LocalIssuer
from warden.user import User, UserOutcome, UserTokenError, UserTokenVerifier

ISS = "https://idp.test/"
AUD = "client-1"
LEEWAY = 30.0


class WallClock:
    """The verifier's epoch clock, held still at a whole second so ages can be exact."""

    def __init__(self, offset: float = 0.0) -> None:
        self.now = float(int(time.time()) + offset)

    def __call__(self) -> float:
        return self.now


def verifier_at(issuer: LocalIssuer, wall: WallClock) -> UserTokenVerifier:
    return issuer.verifier(ISS, AUD, wall_clock=wall, leeway=LEEWAY)


def outcome_of(v: UserTokenVerifier, token: str, max_age_s: float | None) -> str:
    with pytest.raises(UserTokenError) as e:
        v.verify(token, max_age_s)
    return e.value.outcome


def token_issued(issuer: LocalIssuer, wall: WallClock, ago: float, **kw: Any) -> str:
    return issuer.token(iss=ISS, aud=AUD, iat=wall.now - ago, **kw)


# ---- the rule ---------------------------------------------------------------------------------------------------


def test_without_max_age_an_old_token_and_one_with_no_iat_are_accepted_as_in_0_4(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    old = v.verify(token_issued(issuer, wall, ago=86400))
    no_iat = v.verify(issuer.token(iss=ISS, aud=AUD, without_iat=True))
    assert old.iat == int(wall.now) - 86400
    assert no_iat.iat is None


def test_a_token_older_than_max_age_is_refused_even_when_exp_is_far_away(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    token = token_issued(issuer, wall, ago=61, lifetime=10**6)
    assert outcome_of(v, token, 60) == "user_token_too_old"


def test_the_age_limit_is_inclusive(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    exactly = v.verify(token_issued(issuer, wall, ago=60), 60)
    assert exactly.iat == int(wall.now) - 60
    assert outcome_of(v, token_issued(issuer, wall, ago=61), 60) == "user_token_too_old"


def test_the_age_is_measured_on_the_verifiers_clock(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    token = token_issued(issuer, wall, ago=10)
    assert v.verify(token, 60).sub == "user-1"
    wall.now += 51  # the same token, 61 seconds after it was issued
    assert outcome_of(v, token, 60) == "user_token_too_old"


def test_a_token_with_no_iat_is_refused_when_an_age_is_asked_for(issuer: LocalIssuer) -> None:
    v = verifier_at(issuer, WallClock())
    token = issuer.token(iss=ISS, aud=AUD, without_iat=True)
    assert outcome_of(v, token, 60) == "user_iat_missing"


def test_a_future_iat_beyond_the_leeway_is_not_yet_valid(issuer: LocalIssuer) -> None:
    wall = WallClock(offset=-3600)  # the verifier's clock is an hour behind the system clock PyJWT reads
    v = verifier_at(issuer, wall)
    token = issuer.token(iss=ISS, aud=AUD, iat=time.time())
    assert outcome_of(v, token, 60) == "user_token_not_yet_valid"


def test_a_future_iat_inside_the_leeway_counts_as_age_zero_and_buys_no_extra_time(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    token = issuer.token(iss=ISS, aud=AUD, iat=wall.now + 10)  # 10 s ahead: within the 30 s leeway
    assert v.verify(token, 60).sub == "user-1"
    wall.now += 10 + 60  # exactly 60 s after the stated issue time
    assert v.verify(token, 60).sub == "user-1"
    wall.now += 1
    assert outcome_of(v, token, 60) == "user_token_too_old"


def test_the_leeway_is_not_added_to_the_age_limit(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    assert outcome_of(v, token_issued(issuer, wall, ago=LEEWAY + 1), 1) == "user_token_too_old"


def test_a_token_can_be_presented_again_inside_the_window(issuer: LocalIssuer) -> None:
    """Recency, not one-time use: nothing remembers a token that was already shown."""
    wall = WallClock()
    v = verifier_at(issuer, wall)
    token = token_issued(issuer, wall, ago=5)
    first, second = v.verify(token, 60), v.verify(token, 60)
    assert first == second


def test_a_fractional_iat_is_floored_and_the_check_uses_the_fraction(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    fine = v.verify(issuer.token(iss=ISS, aud=AUD, iat=wall.now - 59.9), 60)
    assert fine.iat == int(wall.now) - 60  # floor(wall - 59.9)
    assert outcome_of(v, issuer.token(iss=ISS, aud=AUD, iat=wall.now - 60.1), 60) == "user_token_too_old"


# ---- what iat may be --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [True, False, "1700000000", None, [1], {"a": 1}])
@pytest.mark.parametrize("max_age_s", [None, 60])
def test_an_iat_that_is_not_a_number_is_a_claims_error_with_or_without_an_age_limit(
    issuer: LocalIssuer, bad: object, max_age_s: float | None
) -> None:
    v = verifier_at(issuer, WallClock())
    token = issuer.token(iss=ISS, aud=AUD, claims={"iat": bad})
    assert outcome_of(v, token, max_age_s) == "user_claims_invalid"


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_iat_is_a_claims_error(issuer: LocalIssuer, bad: float) -> None:
    v = verifier_at(issuer, WallClock())
    token = issuer.token(iss=ISS, aud=AUD, claims={"iat": bad})
    assert outcome_of(v, token, 60) == "user_claims_invalid"


@pytest.mark.parametrize("absurd", [-(10**400), -1.7e308, -(2.0**70), -(10**30)])
def test_an_absurdly_negative_iat_is_just_a_very_old_token_clamped_the_same_way_for_int_and_float(
    issuer: LocalIssuer, absurd: float
) -> None:
    v = verifier_at(issuer, WallClock())
    token = issuer.token(iss=ISS, aud=AUD, claims={"iat": absurd})
    unlimited = v.verify(token)
    assert outcome_of(v, token, 60) == "user_token_too_old"
    assert unlimited.iat == -(2**62)


def test_an_int_and_a_float_iat_both_work(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    as_int = v.verify(issuer.token(iss=ISS, aud=AUD, iat=int(wall.now) - 5), 60)
    as_float = v.verify(issuer.token(iss=ISS, aud=AUD, iat=wall.now - 5.5), 60)
    assert as_int.iat == int(wall.now) - 5
    assert as_float.iat == int(wall.now) - 6


# ---- the argument -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [0, 0.0, -1, -0.5, float("nan"), float("inf"), float("-inf"), True, False, "60", [60]])
def test_max_age_s_must_be_a_positive_finite_number(issuer: LocalIssuer, bad: Any) -> None:
    v = verifier_at(issuer, WallClock())
    with pytest.raises(ValueError, match="max_age_s"):
        v.verify("not even a token", bad)  # refused before the token is looked at


@pytest.mark.parametrize("good", [1, 60, 60.5, 0.001, 10**9])
def test_a_positive_finite_max_age_s_is_accepted(issuer: LocalIssuer, good: float) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    assert v.verify(token_issued(issuer, wall, ago=0), good).sub == "user-1"


def test_none_means_no_age_check(issuer: LocalIssuer) -> None:
    wall = WallClock()
    v = verifier_at(issuer, wall)
    assert v.verify(token_issued(issuer, wall, ago=10**6), None).sub == "user-1"


def test_the_other_checks_still_come_first(issuer: LocalIssuer) -> None:
    """A forged or foreign token is refused for what it is, not for its age."""
    wall = WallClock()
    v = verifier_at(issuer, wall)
    stale = token_issued(issuer, wall, ago=3600)
    wrong_audience = issuer.token(iss=ISS, aud="elsewhere", iat=wall.now - 3600)
    assert outcome_of(v, wrong_audience, 60) == "user_audience_invalid"
    assert outcome_of(v, stale, 60) == "user_token_too_old"


# ---- the outcome words and User ---------------------------------------------------------------------------------


@pytest.mark.parametrize("word", ["user_token_too_old", "user_iat_missing"])
def test_the_new_outcome_words_are_registered(word: str) -> None:
    words = typing.get_args(UserOutcome)
    assert word in words
    assert UserTokenError(typing.cast(UserOutcome, word)).outcome == word
    assert str(UserTokenError(typing.cast(UserOutcome, word))) == word


def test_user_still_builds_positionally_and_compares_without_iat() -> None:
    plain = User("u-1", "ada", ("ops",))
    stamped = User("u-1", "ada", ("ops",), 1700000000)
    assert plain.iat is None
    assert stamped.iat == 1700000000
    expected_hash = hash(plain)
    assert plain == stamped  # iat is metadata: the same person is the same user
    assert hash(stamped) == expected_hash


def test_user_is_frozen_and_iat_is_its_last_field() -> None:
    names = [f.name for f in dataclasses.fields(User)]
    assert names == ["sub", "username", "groups", "iat"]
    user = User("u-1", "ada", ())
    with pytest.raises(dataclasses.FrozenInstanceError):
        user.iat = 5  # type: ignore[misc]


def test_a_verified_user_carries_the_issue_time(issuer: LocalIssuer) -> None:
    wall = WallClock()
    user = verifier_at(issuer, wall).verify(token_issued(issuer, wall, ago=30))
    assert user.iat == int(wall.now) - 30


def test_local_issuer_mints_the_iat_it_is_told_to(issuer: LocalIssuer) -> None:
    import jwt  # noqa: PLC0415

    custom = jwt.decode(issuer.token(iss=ISS, aud=AUD, iat=1234.5), options={"verify_signature": False})
    omitted = jwt.decode(issuer.token(iss=ISS, aud=AUD, without_iat=True), options={"verify_signature": False})
    default = jwt.decode(issuer.token(iss=ISS, aud=AUD), options={"verify_signature": False})
    assert custom["iat"] == 1234.5
    assert "iat" not in omitted
    assert abs(default["iat"] - time.time()) < 5
