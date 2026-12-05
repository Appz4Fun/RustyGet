#!/bin/sh
# Compute per-runner Cargo build and test parallelism:
#   jobs = max(2, min(nproc, floor(cgroup memory limit / 2 GiB)))
# Reads the cgroup limit from /sys/fs/cgroup/memory.max (or "max" / missing on
# VMs and macOS, in which case nproc is used directly). With --github-env,
# writes CARGO_BUILD_JOBS to $GITHUB_ENV and logs the computed inputs.
set -eu

cpus="${CI_NPROC_OVERRIDE:-}"
if [ -z "$cpus" ]; then
    cpus=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
fi
cpus=$(printf '%s' "$cpus" | tr -d '[:space:]')
case "$cpus" in
    ''|*[!0-9]*) cpus=2 ;;
esac

cgroup_file="${CGROUP_MEMORY_MAX_FILE:-/sys/fs/cgroup/memory.max}"
mem_max="max"
if [ -r "$cgroup_file" ]; then
    IFS= read -r mem_max < "$cgroup_file" || mem_max="max"
fi
mem_max=$(printf '%s' "$mem_max" | tr -d '[:space:]')

# >= 19 digits (>= 1 EiB) is effectively unlimited and avoids signed 64-bit overflow.
if [ -z "$mem_max" ] || [ "$mem_max" = "max" ] || [ "${#mem_max}" -ge 19 ]; then
    jobs="$cpus"
else
    case "$mem_max" in
        *[!0-9]*)
            jobs="$cpus"
            ;;
        *)
            two_gib=$((2 * 1024 * 1024 * 1024))
            mem_jobs=$((mem_max / two_gib))
            if [ "$mem_jobs" -lt "$cpus" ]; then
                jobs="$mem_jobs"
            else
                jobs="$cpus"
            fi
            ;;
    esac
fi

if [ "$jobs" -lt 2 ]; then
    jobs=2
fi

if [ "${1:-}" = "--github-env" ]; then
    echo "CARGO_BUILD_JOBS=$jobs" >> "${GITHUB_ENV:?GITHUB_ENV is not set}"
    echo "Computed CARGO_BUILD_JOBS=$jobs (cpus=$cpus, memory.max=$mem_max)"
else
    printf '%s\n' "$jobs"
fi
