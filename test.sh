#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
cmp relay.py 'Claude Guard.app/Contents/Resources/relay.py'
for suite in status_test deferred timing mail_test test; do
    /usr/bin/python3 -IB "$suite.py"
done
