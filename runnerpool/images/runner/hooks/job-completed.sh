#!/usr/bin/env bash
# The runner pool's job-completed hook (geekdojo/geekdojo-brain#1230). The
# runner runs it after every job, with always(), as
# `bash --noprofile --norc -e -o pipefail <this file>`. It reads this
# container's own cgroup (the worker has a private cgroup namespace on
# cgroup v2), and when a process of the job was killed for memory it prints
# one GitHub error annotation naming the job's memory limit. A worker runs
# exactly one job, so every kill its cgroup counts is this job's.
#
# It only reports: it has no pipeline and no command substitution, every
# read that can fail is an if condition, it uses only builtins, arithmetic
# runs only on values already checked to be numbers, and it ends with
# exit 0, so it never changes the job's result. $1 exists only for the
# unit test (TC-1230-37); the runner passes no argument.

dir="${1:-/sys/fs/cgroup}"
kills=""
ooms=0
if [ -r "$dir/memory.events" ]; then
	while read -r k v || [ -n "$k" ]; do
		case "$k" in
		oom_kill) kills="$v" ;;
		oom) ooms="$v" ;;
		esac
		k=""
	done <"$dir/memory.events" || kills=""
fi
case "$kills" in
'' | *[!0-9]*)
	printf '%s\n' "rasputin-runner-pool: could not read this job's memory events, so an out-of-memory kill cannot be reported." >&2
	exit 0
	;;
esac
case "$ooms" in
'' | *[!0-9]*) ooms=0 ;;
esac
if [ "$kills" -eq 0 ]; then
	exit 0
fi

limit=""
max=""
if [ -r "$dir/memory.max" ]; then
	read -r max <"$dir/memory.max" || :
fi
case "$max" in
'' | *[!0-9]*) ;;
*) limit=$((max / 1048576)) ;;
esac

if [ "$ooms" -gt 0 ]; then
	if [ -n "$limit" ]; then
		printf '%s\n' "::error title=Out of memory::A process in this job was killed because the job used all of its memory limit of $limit MiB on this board."
	else
		printf '%s\n' "::error title=Out of memory::A process in this job was killed because the job used all of its memory limit on this board."
	fi
else
	if [ -n "$limit" ]; then
		printf '%s\n' "::error title=Out of memory::A process in this job was killed because the board ran out of memory. The job's memory limit on this board is $limit MiB."
	else
		printf '%s\n' "::error title=Out of memory::A process in this job was killed because the board ran out of memory."
	fi
fi
exit 0
