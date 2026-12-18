from status_list_check import MAX_AGE_SECS, MIN_REMAINING_SECS, freshness_failures

HEADER = {"typ": "statuslist+jwt", "alg": "ES256"}
NOW = 1_800_000_000


def test_daily_republished_list_is_fresh():
    assert freshness_failures(HEADER, {"iat": NOW - 3600, "exp": NOW - 3600 + 7 * 24 * 3600}, NOW) == []


def test_list_not_republished_for_26_hours_is_stale():
    iat = NOW - MAX_AGE_SECS
    assert len(freshness_failures(HEADER, {"iat": iat, "exp": iat + 7 * 24 * 3600}, NOW)) == 1


def test_list_close_to_expiry_is_stale():
    assert len(freshness_failures(HEADER, {"iat": NOW, "exp": NOW + MIN_REMAINING_SECS}, NOW)) == 1


def test_list_without_exp_is_stale():
    assert len(freshness_failures(HEADER, {"iat": NOW}, NOW)) == 1


def test_token_that_is_not_a_status_list_is_stale():
    assert len(freshness_failures({"alg": "none"}, {"iat": NOW, "exp": NOW + 7 * 24 * 3600}, NOW)) == 1


if __name__ == "__main__":
    for name, check in list(globals().items()):
        if name.startswith("test_"):
            check()
    print("status list freshness checks passed")
