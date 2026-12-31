#!/bin/sh
# The runner's job-started hook (ACTIONS_RUNNER_HOOK_JOB_STARTED): the board
# check, geekdojo/geekdojo-brain#1224. jobgate decides; this only runs it.
exec /usr/local/lib/rasputin-runner-pool/jobgate
