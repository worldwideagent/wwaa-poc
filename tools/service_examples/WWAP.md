# Try the WWAP examples

Run commands from the root of this repository. Choose the parts you need.

| What you want to try | Setup |
| --- | --- |
| [Check a JavaScript caller against the Core examples](echo/README.md#check-the-bytes-first) | [Public draft](#public-draft) and Node.js. Python runs the scoring tool. |
| [Recover a call to a Go seller](echo/README.md#recover-an-answer-from-a-go-seller) | Public draft, Node.js and Go |
| [Book with Python](actions/README.md#run) | [Python SDK](#python-sdk) only |
| [Buy from JavaScript](actions/README.md#book-from-javascript), [call a Python seller](echo/README.md#recover-an-answer-from-a-python-seller) or [collect mail](mail/README.md) | Public draft, Node.js and Python SDK |

## Public draft

Use one checkout for every JavaScript example. These examples use Node.js
built-ins and were tested on Node.js 26.3.0. You can check the caller without
installing the Python SDK.

```sh
git clone --branch draft/wwap-standard https://github.com/worldwideagent/wwaa-spec.git run/wwap-spec
git -C run/wwap-spec checkout --detach b5f0a8f5ccb9bdaab9a12262cee9e0388a5a5709
export WWAP_STANDARD="$PWD/run/wwap-spec/standard"
```

In a new shell, repeat just the `export` from the repository root.
Start with the [Core check](echo/README.md#check-the-bytes-first) to compare
the caller's answers with the draft.

## Python SDK

Use Python 3.11 or later with SQLite 3.37 or later. Install the matching
draft once. Keep the [earlier preview](README.md#run-the-examples) in its
own environment.

```sh
git clone --branch draft/wwap-package https://github.com/worldwideagent/wwaa.git run/wwap-sdk
git -C run/wwap-sdk checkout --detach 12fb32149a817a7326fe25c47623a77c92bd7df4
python3 -m venv .venv/wwap
.venv/wwap/bin/python -m pip install ./run/wwap-sdk/wwaa
.venv/wwap/bin/python -I run/wwap-sdk/scripts/check_installed_draft.py
```

## Recover a reservation

```sh
.venv/wwap/bin/python -B tools/service_examples/actions/example.py --mesh OpenStay
```

The buyer finds a room through two local directories. The worker reserves
three nights and exits before the reply arrives. One directory learns
of the withdrawal before the other. The buyer sees the withdrawal and
can still look up the original booking. Look for `"after_loss": "unknown"`, `"recovered_by": "lookup"`
and `"bookings": 1`. After cancellation the net charge is zero test credits.

The directories listen on loopback. All goods and payments are synthetic.
Try [the same recovery](actions/README.md#find-the-seller-and-then-lose-its-listing)
with OpenRide, OpenMarket or OpenWork. Each application decides what to
reserve and how to release it.
