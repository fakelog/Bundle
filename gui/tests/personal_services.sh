#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" XDG_RUNTIME_DIR="$tmp/runtime" QT_QPA_PLATFORM=offscreen
mkdir -m 700 "$HOME" "$XDG_RUNTIME_DIR"
cp -- "$1" "$tmp/manager-test"
export ARTIFACT="$tmp/worker ; sample.bundle" TRACE="$tmp/calls"
touch -- "$ARTIFACT"
cat > "$tmp/bundle" <<'PY'
#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
op, mode = os.environ["OP"], os.environ["MODE"]
with open(os.environ["TRACE"], "a") as f:
    f.write(" ".join(args[2:3]) + "\n")
id_ = "org.test.worker"
a, b, c = (dict(sha256=x*64, publisher="e"*64) for x in "abf")
target = None if op == "remove" else b if op == "rollback" else c
arg = os.environ["ARTIFACT"] if op in ("install","update") else id_
row_id = "org.test.other" if op == "install" else id_
sel = dict(uid=os.getuid(), id=row_id, generation=2, current=a, previous=b, history=[b,a])
gen = 0 if op == "install" else 2
after = dict(sel, id=id_, current=target, previous=None if op in ("install","remove") else a,
             generation=gen+1,history=[c] if op == "install" else [b,a,c] if op == "update" else [b,a])

resources = dict(network="none",cpu_quota_percent=50,memory_max_bytes=67108864,tasks_max=10)
assert args[:2] == ["service","personal"] and args[-1] == "--json"
call = args[2:-1]
if call == ["list"]:
    with open(os.environ["TRACE"]) as f:
        refreshed = f.read().splitlines().count("list") > 1 and mode == "ok"
    result = ([sel,after] if op == "install" else [] if op == "remove" else [after]) if refreshed else [sel]
elif call == ["info", row_id]:
    result = sel
elif call == [op+"-plan",arg]:
    plan = dict(uid=os.getuid(), id=id_, scope="personal-user", operation=op, generation=gen,
                entrypoint="bin/worker", resources=resources)
    result = dict(plan=plan, plan_sha256="c"*64)
    if op == "start":
        plan.update(version=1,revision=a,selection_sha256="d"*64)
        result.update(execution_attempted=False,readiness_claimed=False)
    else:
        plan.update(current=None if op == "install" else a,target=target,prior_state_sha256="d"*64 if gen else None)
        if op == "remove":
            plan.update(entrypoint=None,resources=None)
    if mode == "invalid":
        plan["scope"] = "system"
elif call == [op,arg,"--expected-plan-sha256","c"*64,"--confirm"] and op != "start":
    if mode == "stale":
        sys.exit(1)
    result = dict(after, generation=gen if mode == "badreceipt" else gen+1)
else:
    sys.exit(2)
print(json.dumps(result))
PY
chmod 700 "$tmp/bundle"
for pair in install:ok update:ok rollback:ok remove:ok start:ok rollback:cancel rollback:invalid rollback:stale remove:badreceipt; do
    OP=${pair%:*}; MODE=${pair#*:}; export OP MODE
    : > "$TRACE"
    timeout 30s "$tmp/manager-test"
    expected=$(printf 'list\ninfo\n%s-plan' "$OP")
    if [ "$OP" != start ] && [ "$MODE" != cancel ] && [ "$MODE" != invalid ]; then
        expected=$(printf '%s\n%s' "$expected" "$OP")
        expected=$(printf '%s\nlist' "$expected")
    fi
    [ "$(cat "$TRACE")" = "$expected" ] || { cat "$TRACE" >&2; exit 1; }
done
