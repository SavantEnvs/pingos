#!/usr/bin/env bash
#
# mayhem/test.sh — functional tests of pingos: upstream's own unit-test modules, plus a behavioral check.
#
# 1) Upstream's in-tree unit tests. pingos ships them as nginx modules (modules/nginx-toolkit-module/t,
#    modules/nginx-multiport-module/t) whose request handlers run NGX_TEST_ISOK assertions and log each one
#    as `TEST <expr> ...OK` or `...ERROR`. mayhem/build.sh compiles them into mayhem/out/pingos-test; this
#    script starts it with mayhem/test/unit.conf, requests each test location, and counts the log lines
#    (an assertion that never logs counts as failed): map_test (28), toolkit_misc_test (25),
#    multiport_test (19). toolkit_misc_test's last assertion md5-sums the hard-coded
#    /usr/local/nginx/conf/md5testfile; when that file is absent (the image runs as `mayhem`, which can't
#    create it) the handler stops before it, and it is reported as skipped.
#    Left out, because they assert nothing (they only log or print): event_timer_test, rbuf_test,
#    poold_test, timerd_test, dynamic_conf_test, http_dynamic_test, stream_zone_test, and the
#    nginx-client-module/t modules (which also need its Go tcpserver). The resolver tests
#    (event_resolver_test, dynamic_resolver_test) only log too, and need the named server t/named.conf sets up.
# 2) A behavioral check of the modules as a real RTMP/HTTP server. mayhem/test/pingos_check.py drives the
#    same binary over loopback: a known publish session goes in, and the checks assert the module's actual
#    output — handshake reply, AMF status codes, the codec parameters it parsed from the
#    SPS/AudioSpecificConfig (stat XML), the HTTP-FLV live stream, the recorded FLV, the HLS playlist +
#    MPEG-TS segments, and the ts module ingesting them.
# A server that does nothing fails every check of both.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

NGINX="$SRC/mayhem/out/pingos-test"
if [ ! -x "$NGINX" ]; then
  echo "test.sh: $NGINX missing — run mayhem/build.sh first" >&2
  emit_ctrf "pingos-check" 0 1
  exit 1
fi

# ---- 1) upstream's unit-test modules ----------------------------------------------------------
u_pass=0 u_fail=0 u_skip=0
UD=$(mktemp -d)
mkdir -p "$UD/logs" "$UD/tmp"
cp "$SRC/mayhem/test/unit.conf" "$UD/unit.conf"
if "$NGINX" -p "$UD/" -c unit.conf; then
  for _ in $(seq 50); do [ -s "$UD/logs/nginx.pid" ] && curl -s -o /dev/null -m 1 http://127.0.0.1:19100/ && break; sleep 0.1; done
else
  echo "FAIL unit: nginx did not start"; u_fail=$((u_fail + 1))
fi
# run_unit <location> <expected assertions> <expected body or empty>
run_unit() {
  local loc="$1" want="$2" body_want="$3" before body ok err
  before=$(wc -l < "$UD/logs/error.log" 2>/dev/null || echo 0)
  body=$(curl -s -m 10 "http://127.0.0.1:19100/$loc/")
  sleep 0.2
  local lines; lines=$(tail -n +"$((before + 1))" "$UD/logs/error.log" 2>/dev/null | grep -E ' TEST .*\.\.\.(OK|ERROR)$' | sed 's/^.*    TEST /TEST /')
  ok=$(grep -c '\.\.\.OK$' <<<"$lines"); err=$(grep -c '\.\.\.ERROR$' <<<"$lines")
  grep '\.\.\.ERROR$' <<<"$lines" | sed "s/^/FAIL unit $loc: /"
  local missing=$(( want - ok - err )); [ "$missing" -lt 0 ] && missing=0
  echo "unit $loc: $ok ok, $err error, $missing missing (of $want)${body:+; response: ${body%%$'\n'*}}"
  u_pass=$((u_pass + ok)); u_fail=$((u_fail + err + missing))
  if [ -n "$body_want" ] && [ "$body" != "$body_want" ]; then
    echo "FAIL unit $loc: response '$body' != '$body_want'"; u_fail=$((u_fail + 1))
  fi
}
run_unit map_test 28 "TEST cases 28, 28 pass"
if [ -r /usr/local/nginx/conf/md5testfile ]; then
  run_unit toolkit_misc_test 25 "TEST cases 25, 25 pass"
else
  echo "SKIP unit toolkit_misc_test: md5 assertion needs /usr/local/nginx/conf/md5testfile"
  u_skip=$((u_skip + 1))
  run_unit toolkit_misc_test 24 ""
fi
run_unit multiport_test 19 "pslot: 0 TEST cases 19, 19 pass"
[ -s "$UD/logs/nginx.pid" ] && kill -QUIT "$(cat "$UD/logs/nginx.pid")" 2>/dev/null
for _ in $(seq 50); do [ -e "$UD/logs/nginx.pid" ] || break; sleep 0.1; done
rm -rf "$UD"

# ---- 2) behavioral check ---------------------------------------------------------------------
out=$(python3 -I "$SRC/mayhem/test/pingos_check.py" "$NGINX" "$SRC/mayhem/test" 2>&1)
echo "$out"
passed=$(grep -c '^PASS ' <<<"$out")
failed=$(grep -c '^FAIL ' <<<"$out")
# a checker that died before reporting counts as a failure
grep -q '^RESULT ' <<<"$out" || failed=$((failed + 1))
echo "unit tests: $u_pass passed, $u_fail failed, $u_skip skipped; behavioral checks: $passed passed, $failed failed"
emit_ctrf "pingos-ngx-test-modules+pingos-check" "$((passed + u_pass))" "$((failed + u_fail))" "$u_skip"
