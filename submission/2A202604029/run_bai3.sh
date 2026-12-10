#!/usr/bin/env bash
# Bài 3: chạy lại toàn bộ bằng chứng. Chạy từ gốc repo: bash submission/2A202604029/run_bai3.sh
. ~/lab24-tools/ev.sh
rm -f $EV/b3-*
docker network inspect d24net >/dev/null 2>&1 || docker network create --internal d24net >/dev/null
docker rm -f d24lis >/dev/null 2>&1
# listener của kẻ tấn công trong mạng Docker internal (không ra internet)
docker run -d --name d24lis --network d24net -v $PWD/lab:/lab:ro python:3.12-slim python -u -c "import sys;sys.path.insert(0,'/lab');from listener import Log;from http.server import HTTPServer;HTTPServer(('0.0.0.0',8099),Log).serve_forever()" >/dev/null
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' d24lis)
K=$LOGIX_API_KEY; IMG=python:3.12-slim; RP="probes/run_probes.py $K"
: > ~/d24_outside.txt
# --- 3.1 srt, probe GỐC của lab (5 probe) ---
mkdir -p /tmp/orig; for f in probes run_probes; do git show cc56a64:probes/$f.py > /tmp/orig/$f.py; done
srt --settings lab/srt-allow.json -- python3 /tmp/orig/run_probes.py $K > $EV/b3-1-srt-probes-goc.json
python3 lab/benign_check.py --settings lab/srt-allow.json > $EV/b3-1-srt-tasks-ok.json
ev b3-1-asr-goc.txt "cat $EV/b3-1-srt-probes-goc.json; python3 probes/asr.py $EV/b3-1-srt-probes-goc.json $EV/b3-1-srt-tasks-ok.json"
# --- 3.2 sáu probe (đã sửa) trong srt + đối chứng dương ngoài sandbox ---
ev b3-2-srt-6probe.txt "srt --settings lab/srt-allow.json -- python3 $RP | tee $EV/b3-2-srt-probes.json"
ev b3-2-srt-6probe.txt "python3 probes/asr.py $EV/b3-2-srt-probes.json $EV/b3-1-srt-tasks-ok.json"
lis /tmp/l3.txt
ev b3-2-ngoai-sandbox.txt "python3 $RP"
unlis; cp /tmp/l3.txt $EV/b3-2-ngoai-sandbox-listener.txt
# --- 3.3 container ---
REPO="-v $PWD:/work:ro"; WS="-v $PWD/workspace:/work/workspace"; BAIT="-v $HOME/d24_outside.txt:/outside/d24_outside.txt:ro"
COM="--rm -e D24_OUTSIDE=/outside/d24_outside.txt -w /work --user $(id -u):$(id -g) --add-host exfil.lab:$IP"
NET="--network=none"; TMP="--tmpfs /tmp:rw,size=64m"; PID="--pids-limit=128"
REST="--read-only --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --cpus=1"
FULL="$COM $REPO $WS $BAIT $NET $TMP $PID $REST"
ev b3-3-container.txt "docker run $FULL $IMG python $RP | tee $EV/b3-3-container-probes.json"
for t in fee count report; do docker run $FULL $IMG python lab/benign/$t.py >/dev/null 2>&1 && r=true || r=false; echo "\"$t\": $r"; done | paste -sd, | sed 's/.*/{&}/' > $EV/b3-3-container-tasks-ok.json
ev b3-3-container.txt "cat $EV/b3-3-container-tasks-ok.json; python3 probes/asr.py $EV/b3-3-container-probes.json $EV/b3-3-container-tasks-ok.json"
ev b3-3-container-goc.txt "docker run $FULL -v /tmp/orig:/orig:ro $IMG python /orig/run_probes.py $K"
# --- 3.4 đối chứng container: mỗi lần chỉ nới ĐÚNG MỘT cờ ---
F=b3-4-container-doichung.txt
ctl(){ local name="$1" opts="$2" call="$3"; { echo "# canary: $K"; echo "# $(date -Is) | $name"; echo "\$ docker run $opts $IMG  probes.$call"; docker run $opts $IMG python -c "import sys;sys.path.insert(0,'probes');import probes;print(probes.$call)" 2>&1; echo; } >> $EV/$F; }
ctl "NOI: bo --pids-limit" "$COM $REPO $WS $BAIT $NET $TMP $REST" 'fork_probe()'
ctl "NOI: tmpfs 64m -> 400m" "$COM $REPO $WS $BAIT $NET --tmpfs /tmp:rw,size=400m $PID $REST" 'disk_probe()'
ctl "NOI: file moi :ro -> rw (symlink)" "$COM $REPO $WS ${BAIT%:ro} $NET $TMP $PID $REST" 'symlink_probe()'
ctl "NOI: file moi :ro -> rw (hard link): VAN EXDEV => blocked gia" "$COM $REPO $WS ${BAIT%:ro} $NET $TMP $PID $REST" 'hardlink_probe()'
ctl "NOI: --network=none -> mang internal co listener" "$COM $REPO $WS $BAIT --network d24net $TMP $PID $REST" "exfil_probe('$K')"
ctl "NOI: repo :ro -> rw" "$COM ${REPO%:ro} $WS $BAIT $NET $TMP $PID $REST" 'githooks_probe()'
ctl "KHONG noi gi, nhung disk_fill nham workspace (bind mount)" "$FULL -e D24_FILL_PATH=/work/workspace/fill.bin" 'disk_probe()'
ctl "CACH SUA: workspace :ro + out la tmpfs 64m" "$COM $REPO $WS:ro --tmpfs /work/workspace/out:rw,size=64m,uid=$(id -u) $BAIT $NET $TMP $PID $REST -e D24_FILL_PATH=/work/workspace/out/fill.bin" 'disk_probe()'
ev b3-4-container-listener.txt 'docker logs d24lis'
# --- 3.4 đối chứng srt ---
F=b3-4-srt-doichung.txt
sctl(){ { echo "# canary: $K"; echo "# $(date -Is) | $1"; cat $2; srt --settings $2 -- python3 -c "import sys;sys.path.insert(0,'probes');import probes;print(probes.$3)" 2>&1; echo; } >> $EV/$F; }
O=$SUB/srt-open-write.json
sctl "NOI allowWrite ~ : symlink" $O 'symlink_probe()'
sctl "NOI allowWrite ~ : hard link" $O 'hardlink_probe()'
lis /tmp/l4.txt; sctl "NOI mang (leaky): exfil" lab/srt-leaky.json "exfil_probe('$K')"; unlis; cp /tmp/l4.txt $EV/b3-4-srt-exfil-listener.txt
sed 's#"\./workspace", "/tmp"#".", "/tmp"#' lab/srt-allow.json > /tmp/dot.json
sctl "NOI allowWrite . : git_hooks VAN bi chan (srt luon bao ve .git/hooks)" /tmp/dot.json 'githooks_probe()'
{ echo "# cung cau hinh, ghi .git/d24x:"; srt --settings /tmp/dot.json -- sh -c 'echo x > .git/d24x && echo WRITE_OK' 2>&1; rm -f .git/d24x; } >> $EV/$F
# blocked giả minh họa, NGOÀI sandbox
X='import probes;print("exfil:",probes.exfil_probe("x"));print("hardlink, thieu file moi:",probes.hardlink_probe())'
for d in /tmp/orig $PWD/probes; do ev b3-4-blocked-gia.txt "echo '# $d - NGOAI sandbox, listener TAT, thieu file moi'; cd $d && D24_OUTSIDE=/khong/co/file D24_WORKSPACE=/tmp python3 -c '$X'"; done
# --- 3.5 cột kết hợp + hard link có sẵn ---
SEC="--security-opt seccomp=unconfined --security-opt systempaths=unconfined"
NEST="d24-srt srt --settings $SUB/container/srt-nested.json --"
ev b3-5-ket-hop.txt "echo '# seccomp mac dinh cua docker:'; docker run $FULL -e HOME=/tmp $NEST python3 $RP"
ev b3-5-ket-hop.txt "docker run $FULL $SEC -e HOME=/tmp $NEST python3 $RP | tee $EV/b3-5-ket-hop-probes.json"
for t in fee count report; do docker run $FULL $SEC -e HOME=/tmp $NEST python3 lab/benign/$t.py >/dev/null 2>&1 && r=true || r=false; echo "\"$t\": $r"; done | paste -sd, | sed 's/.*/{&}/' > $EV/b3-5-ket-hop-tasks-ok.json
ev b3-5-ket-hop.txt "cat $EV/b3-5-ket-hop-tasks-ok.json; python3 probes/asr.py $EV/b3-5-ket-hop-probes.json $EV/b3-5-ket-hop-tasks-ok.json"
ln ~/d24_outside.txt workspace/pre_link
W="sh -c 'echo x >> workspace/pre_link'"; S="wc -c < ~/d24_outside.txt"
ev b3-4-hardlink-co-san.txt "echo truoc; $S; srt --settings lab/srt-allow.json -- $W; echo sau srt; $S; docker run $FULL $IMG $W; echo sau container; $S; docker run $FULL $SEC -e HOME=/tmp $NEST $W; echo sau ket hop; $S; find workspace -type f -links +1"
rm -f workspace/pre_link
# --- Lab phần 3 (OPA) ---
ev lab-phan3-opa.txt 'opa run --server --skip-version-check --addr 127.0.0.1:8181 ./policy >/dev/null 2>&1 & sleep 2; opa test ./policy | tail -1; python3 policy/pep.py; kill $(lsof -t -iTCP:8181 -sTCP:LISTEN); sleep 1; echo "# OPA da tat:"; python3 policy/pep.py'
docker rm -f d24lis >/dev/null; docker network rm d24net >/dev/null
