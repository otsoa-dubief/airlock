# Copyright 2026 Otsoa Dubief
# SPDX-License-Identifier: Apache-2.0
"""Patterns run on text the agent writes: none may backtrack exponentially (CodeQL py/redos)."""
import time

from conftest import airlock

rules = __import__(f"{airlock.__name__}.rules", fromlist=["rules"])


def test_net_hosts_is_linear():
    for text in ("dig" + " !==!" * 40 + " ", "nc" + " -a=b" * 40 + " x", "dig" + " a=b=c" * 40 + " "):
        start = time.monotonic()
        rules.NET_HOSTS.search(text)
        assert time.monotonic() - start < 0.5


def test_net_hosts_still_finds_hosts():
    assert rules.NET_HOSTS.findall("dig example.com") == ["example.com"]
    assert rules.NET_HOSTS.findall("nslookup -type=txt leak.evil.net") == ["leak.evil.net"]
    assert rules.NET_HOSTS.findall("dig a=b=c d.evil.com") == ["d.evil.com"]


shell = __import__(f"{airlock.__name__}.shell", fromlist=["shell"])


def test_031_patterns_stay_linear():
    """Long inputs the 0.3.1 patterns once took minutes on: digits before <, a dotted name before Path.home(),
    spaces after /, and a number too long for int()."""
    cases = [(shell.INPUT_REDIRECTION.findall, "a" + "1" * 190_000),
             (shell.fold, "a." * 40_000),
             (shell.fold, "/" + " " * 40_000),
             (shell.fold, "'" + " " * 40_000 + "/"),
             (rules._inet_aton, "1" * 10_000),
             (rules._inet_aton, "0" * 10_000 + "251.0.0.1"),
             (shell.bare_words, "cat " + "'a'<" * 30_000),
             (shell.bare_words, "".join(f"grep x f{i}\n" for i in range(6000))),
             (shell.bare_words, "".join(f"git rm --cached f{i}\n" for i in range(2000))),
             (shell.redirection_targets, "cat <<A\n" * 20_000),
             (shell.redirection_targets, "sh -c '" * 2_000 + "cat <.env"),
             (shell.redirection_targets, "a <" + " <" * 60_000),
             (shell.redirect_targets, "a >&" + " " * 60_000 + "x"),
             (shell.redirect_targets, "a" + ">" * 60_000),
             (shell.opened_for_writing, ("x >& 'a'" + " " * 200) * 300),
             (shell.without_regex_groups, "grep '" + "(.*?)" * 30_000 + "'"),
             (shell.without_regex_groups, "grep '" + "(?P<" * 30_000 + "'")]
    for fn, text in cases:
        start = time.monotonic()
        fn(text)
        assert time.monotonic() - start < 1.0, (fn.__name__, text[:12])


def test_inet_aton_leading_zeros():
    assert str(rules._inet_aton("0" * 50 + "251.0376.0251.0376")) == "169.254.169.254"
