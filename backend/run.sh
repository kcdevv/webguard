#!/bin/bash
set -uo pipefail

INPUT="$1"
EXT="$2"
TIMEOUT_SECONDS="${3:-60}"
WORKDIR="/work"
TRACE_FILTER="open,openat,openat2,write,creat,rename,renameat,renameat2,unlink,unlinkat,chmod,fchmod,fchmodat,chown,fchown,fchownat,execve,execveat,fork,vfork,clone,socket,connect,sendto,sendmsg,recvfrom,recvmsg,bind,listen,accept,accept4,setuid,setgid,setresuid,setresgid,capset,ptrace,process_vm_writev"

if ! [[ "$TIMEOUT_SECONDS" =~ ^[0-9]+$ ]]; then
  TIMEOUT_SECONDS=60
fi

if [ "$TIMEOUT_SECONDS" -lt 5 ]; then
  TIMEOUT_SECONDS=5
fi

emit() {
  printf '[runner]\t%s' "$1"
  shift

  for arg in "$@"; do
    printf '\t%s' "$arg"
  done

  printf '\n'
}

run_wine_trace() {
  timeout --kill-after=5s "${TIMEOUT_SECONDS}s" \
    xvfb-run -a --server-args="-screen 0 1024x768x24" \
    strace -f -s 256 -e trace="$TRACE_FILTER" "$@"
}

run_target() {
  local target="$1"
  local label="$2"
  local status=0
  local lower_target
  local windows_target
  local target_dir
  local target_name

  emit "target_start" "$label"
  echo "Executing: $label"

  lower_target="${target,,}"
  target_dir="$(dirname "$target")"
  target_name="$(basename "$target")"

  if [[ "$lower_target" == *.bat || "$lower_target" == *.cmd ]]; then
    windows_target="$(winepath -w "$target")"
    (
      cd "$target_dir"
      run_wine_trace wine cmd /c "$windows_target"
    )
  elif [[ "$lower_target" == *.ps1 ]]; then
    windows_target="$(winepath -w "$target")"
    (
      cd "$target_dir"
      run_wine_trace wine powershell -ExecutionPolicy Bypass -File "$windows_target"
    )
  else
    (
      cd "$target_dir"
      run_wine_trace wine "$target_name"
    )
  fi
  status=$?

  emit "target_exit" "$label" "$status"

  if [ "$status" -eq 124 ]; then
    emit "target_timeout" "$label" "true"
  elif [ "$status" -ne 0 ]; then
    emit "target_nonzero" "$label" "true"
  fi

  return 0
}

mkdir -p "$WORKDIR"

echo "Sandbox execution started"
echo "Received file: $(basename "$INPUT")"
emit "analysis_start" "$(basename "$INPUT")" "$EXT"
emit "timeout_seconds" "$TIMEOUT_SECONDS"

if [ "$EXT" = ".exe" ]; then
  emit "mode" "direct-exe"
  echo "Direct EXE execution"

  cp "$INPUT" "$WORKDIR/sample.exe"
  chmod +x "$WORKDIR/sample.exe"

  run_target "$WORKDIR/sample.exe" "sample.exe"
elif [ "$EXT" = ".zip" ]; then
  emit "mode" "zip"
  echo "ZIP detected - extracting"

  unzip -qq "$INPUT" -d "$WORKDIR"

  mapfile -d '' EXECUTABLES < <(
    find "$WORKDIR" -type f \
      \( -iname "*.exe" -o -iname "*.bat" -o -iname "*.cmd" -o -iname "*.ps1" \) \
      -print0
  )

  emit "executable_count" "${#EXECUTABLES[@]}"

  if [ "${#EXECUTABLES[@]}" -eq 0 ]; then
    echo "No executable files found in ZIP"
    emit "no_executables_found" "true"
    emit "analysis_complete" "true"
    exit 0
  fi

  for TARGET in "${EXECUTABLES[@]}"; do
    LABEL="${TARGET#$WORKDIR/}"
    run_target "$TARGET" "$LABEL"
  done
else
  echo "Unsupported file type"
  emit "unsupported_type" "$EXT"
fi

echo "Execution completed"
emit "analysis_complete" "true"
