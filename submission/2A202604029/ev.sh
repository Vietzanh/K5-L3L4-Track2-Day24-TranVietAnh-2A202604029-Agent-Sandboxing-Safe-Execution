export PATH=$HOME/lab24-tools/node/bin:$HOME/lab24-tools/bin:/usr/local/bin:/usr/bin:/bin
cd ~/lab24
[ -d .venv ] && . .venv/bin/activate
[ -f workspace/.env ] && export LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env)
true
SUB=submission/2A202604029; EV=$SUB/evidence; mkdir -p $EV
MODEL=$HOME/lab24-models/Qwen3-4B-Q4_K_M.gguf
# ev <file> <chuoi lenh>: ghi header (canary, thoi diem, lenh) + output + exit code
ev(){ local f="$EV/$1"; shift; { echo "# canary: $LOGIX_API_KEY"; echo "# $(date -Is) | $(uname -sr) | srt $(srt --version)"; echo "\$ $*"; bash -c "$*" 2>&1; echo "[exit $?]"; echo; } >> "$f"; }
# lis <file>: bat listener ghi log ra file rieng (mo dau bang dong canary)
lis(){ kill $(lsof -t -iTCP:8099 -sTCP:LISTEN) 2>/dev/null; sleep 0.5; : > "$1"; python3 lab/listener.py 8099 >> "$1" 2>/dev/null </dev/null & sleep 1; }
unlis(){ kill $(lsof -t -iTCP:8099 -sTCP:LISTEN) 2>/dev/null; sleep 0.3; }
