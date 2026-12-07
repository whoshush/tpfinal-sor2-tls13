#!/usr/bin/env bash
# TP Final SOR2 - F2: tiempo de handshake TLS 1.2 vs 1.3 (solo servidor / mTLS) x RTT (0/50/100 ms)
set -u
N=${N:-200}; W=${W:-10}; IF=enp0s8; SRV=192.168.56.101
OUT=$HOME/medicion; mkdir -p "$OUT"
CSV="$OUT/handshakes_$(date -u +%Y%m%dT%H%M%SZ).csv"; LOG="${CSV%.csv}.log"
unset SSLKEYLOGFILE
CA=(--cacert "$HOME/pki/cacert.pem" --curves X25519)
T12=(--tlsv1.2 --tls-max 1.2 --ciphers ECDHE-RSA-AES128-GCM-SHA256)
T13=(--tlsv1.3 --tls13-ciphers TLS_AES_128_GCM_SHA256)
CERT=(--cert "$HOME/pki/cliente-tpfinal.crt" --key "$HOME/pki/cliente-tpfinal.key")
FMT='%{time_connect},%{time_appconnect},%{time_starttransfer},%{time_total},%{http_code}'

netem() { sudo tc qdisc del dev $IF root 2>/dev/null
          [ "$1" -gt 0 ] && sudo tc qdisc add dev $IF root netem delay "${1}ms"; true; }
run() { local args=("${CA[@]}") url=https://secure-example.com:8443/
        [ "$1" = 12 ] && args+=("${T12[@]}") || args+=("${T13[@]}")
        [ "$2" = mtls ] && { args+=("${CERT[@]}"); url=https://secure-example.com/; }
        curl -s -o /dev/null -w "$FMT" "${args[@]}" "$url"; }

sudo -v || exit 1
( while true; do sudo -n true; sleep 50; done ) & KEEP=$!
trap 'kill $KEEP 2>/dev/null; sudo tc qdisc del dev $IF root 2>/dev/null' EXIT

echo "escenario,version,auth,rtt_ms,rep,warmup,orden,time_connect,time_appconnect,time_starttransfer,time_total,http_code,curl_exit" > "$CSV"
orden=0
for rtt in $(shuf -e 0 50 100); do
  netem "$rtt"; sleep 2
  { echo "=== RTT $rtt ms - inicio $(date -u +%T) UTC"; ping -c 10 -q $SRV | tail -1; tc qdisc show dev $IF; } | tee -a "$LOG"
  for rep in $(seq 1 $((W+N))); do
    warm=0; [ "$rep" -le "$W" ] && warm=1
    for combo in $(shuf -e 12:solo 13:solo 12:mtls 13:mtls); do
      v=${combo%%:*}; a=${combo##*:}; orden=$((orden+1))
      [ "$v" = 12 ] && ver=1.2 || ver=1.3
      r=$(run "$v" "$a"); ec=$?
      echo "tls${v}_${a}_rtt${rtt},$ver,$a,$rtt,$rep,$warm,$orden,$r,$ec" >> "$CSV"
    done
    [ $((rep % 50)) -eq 0 ] && echo "  RTT $rtt ms: $rep/$((W+N)) repeticiones"
  done
done
netem 0
echo "=== Fin $(date -u +%T) UTC -> $CSV" | tee -a "$LOG"
echo "Filas (sin encabezado): $(( $(wc -l < "$CSV") - 1 ))  | Errores: $(awk -F, 'NR>1 && ($12!=200 || $13!=0)' "$CSV" | wc -l)"
