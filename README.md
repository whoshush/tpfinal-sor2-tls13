# Paquete de reproducibilidad — TP Final SOR2 (tema F2: TLS 1.3 frente a TLS 1.2)

Autor: Lautaro Nicolas Alvo — Sistemas Operativos y Redes 2, UNGS, segundo semestre de 2026.

Este paquete permite reconstruir el laboratorio del informe `TPFinal_SOR2_2026_2s_AlvoLautaro.pdf`, repetir la medición
de los 12 escenarios (versión de TLS × autenticación × RTT configurado) y regenerar todas las tablas y figuras estadísticas.

## Contenido

| Ruta | Qué es |
|---|---|
| `README.md` | Este documento. |
| `apache/` | Archivos de configuración de Apache usados en los experimentos (copiados del servidor). |
| `pki/` | Archivos **públicos** de la PKI: certificado de la CA, CRL, certificados del servidor y del cliente y `ca.conf`. |
| `medicion/medir.sh` | Script de medición (se ejecuta en el cliente). |
| `medicion/analizar.py` | Script de análisis estadístico. |
| `medicion/handshakes_20261125T022339Z.csv` | Datos crudos de la campaña analizada en el informe (2.520 filas). |
| `medicion/handshakes_20261125T022339Z.log` | Registro de la campaña: `ping` de 10 paquetes y estado de `tc qdisc` antes de cada nivel de RTT. |
| `medicion/resultados/` | Salidas de `analizar.py` sobre ese CSV (tablas CSV, figuras PNG y `resumen.txt`). |
| `capturas/*.pcapng` | Una captura por escenario (sin RTT y con RTT de 100 ms), usadas para contar mensajes y round-trips. |

### Qué no se incluye y por qué

- **Claves privadas** (`*.key`, clave de la CA): no se publican. Quien reproduzca el laboratorio debe generar las propias
  con los comandos de la sección 3; los certificados de `pki/` sirven como referencia de los campos y extensiones
  usados, pero no permiten autenticarse sin su clave.
- **`keys.log`** (secretos de sesión exportados con `SSLKEYLOGFILE`): permite descifrar las capturas y se entrega a pedido.
  Al repetir las capturas se genera uno nuevo (sección 6).

## 1. Entorno

- Anfitrión Windows 11 con Oracle VirtualBox y dos máquinas virtuales Ubuntu Server 24.04.5 LTS.
- **Servidor** (`tp4server`, usuario `reserved`): Apache 2.4.58 con `mod_ssl`, OpenSSL 3.0.13. Interfaz Host-only `enp0s8`
  con `192.168.56.101/24`.
- **Cliente** (`TPfinalSOR`, usuario `vboxuser`): curl 8.5.0 con OpenSSL 3.0.13, tshark, Python 3 con pandas, SciPy y
  matplotlib. Interfaz Host-only `enp0s8` con `192.168.56.103/24`.
- Cada VM tiene además un adaptador NAT (`enp0s3`) solo para instalar paquetes; la red Host-only no tiene puerta de enlace.
- Recomendación: deshabilitar Hyper-V en el anfitrión y no ejecutar otras cargas durante la medición.

## 2. Red del cliente

```bash
echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
sudo tee /etc/netplan/50-cloud-init.yaml > /dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: true
      dhcp4-overrides: {use-dns: false}
      nameservers: {addresses: [8.8.8.8, 1.1.1.1]}
    enp0s8:
      dhcp4: false
      addresses: [192.168.56.103/24]
EOF
sudo chmod 600 /etc/netplan/50-cloud-init.yaml && sudo netplan try

echo 'wireshark-common wireshark-common/install-setuid boolean true' | sudo debconf-set-selections
sudo apt update && sudo DEBIAN_FRONTEND=noninteractive apt install -y \
     curl tshark wrk python3-pandas python3-scipy python3-matplotlib
sudo usermod -aG wireshark vboxuser
echo '192.168.56.101 secure-example.com' | sudo tee -a /etc/hosts
```

El servidor usa la misma estructura con `192.168.56.101/24` en `enp0s8`.

## 3. PKI (CA propia)

Los archivos de `pki/` son los del laboratorio: CA `C=AR, ST=Buenos Aires, O=UNGS, OU=Sistemas, CN=TP4 CA laboratorio`
(RSA 2048, SHA-256, válida de 2026 a 2036), certificado del servidor `CN=secure-example.com` (serie 1001) y del cliente
`CN=cliente-tpfinal` (serie 1003), todos RSA 2048 firmados con SHA-256, y la CRL que revoca la serie 1000 (TP4).
Para reconstruir la PKI con claves propias, en el servidor:

```bash
# CA (ca.conf toma el directorio de la variable TP4_CA_DIR)
export TP4_CA_DIR=~/tp4/CA
mkdir -p $TP4_CA_DIR/{newcerts,private} && chmod 700 $TP4_CA_DIR/private
touch $TP4_CA_DIR/index.txt && echo 1000 > $TP4_CA_DIR/serial && echo 1000 > $TP4_CA_DIR/crlnumber
cp pki/ca.conf $TP4_CA_DIR/ca.conf
openssl req -config $TP4_CA_DIR/ca.conf -x509 -new -newkey rsa:2048 -sha256 -days 3650 -extensions v3_ca \
     -keyout $TP4_CA_DIR/private/cakey.pem -out $TP4_CA_DIR/cacert.pem \
     -subj "/C=AR/ST=Buenos Aires/O=UNGS/OU=Sistemas/CN=TP4 CA laboratorio"      # pide frase de paso para la clave de la CA
chmod 600 $TP4_CA_DIR/private/cakey.pem

# Certificado del servidor (el perfil server_cert agrega subjectAltName=DNS:secure-example.com)
openssl req -new -newkey rsa:2048 -nodes -keyout tp4-server.key -out server.csr \
     -subj "/C=AR/ST=Buenos Aires/O=UNGS/OU=Sistemas/CN=secure-example.com"
openssl ca -config $TP4_CA_DIR/ca.conf -extensions server_cert -in server.csr -out server-ca.crt

# CRL (vigencia de 30 días: regenerarla si venció: con una CRL vencida, la verificación del cliente falla)
openssl ca -config $TP4_CA_DIR/ca.conf -gencrl -out crl.pem

sudo mkdir -p /etc/ssl/tp4 && sudo cp $TP4_CA_DIR/cacert.pem crl.pem server-ca.crt /etc/ssl/tp4/
sudo install -m 600 tp4-server.key /etc/ssl/private/tp4-server.key
```

La `policy_match` de `ca.conf` exige que país, provincia y organización del solicitante coincidan con los de la CA.

En el cliente (la clave privada nunca sale de él; a la CA solo viaja la CSR):

```bash
mkdir -p ~/pki && chmod 700 ~/pki && cd ~/pki
openssl req -new -newkey rsa:2048 -nodes -keyout cliente-tpfinal.key -out cliente-tpfinal.csr \
     -subj "/C=AR/ST=Buenos Aires/O=UNGS/OU=Sistemas/CN=cliente-tpfinal"
chmod 600 cliente-tpfinal.key
scp cliente-tpfinal.csr reserved@192.168.56.101:~/
```

De nuevo en el servidor, firmar con el perfil de cliente y verificar contra la CA y la CRL:

```bash
openssl ca -config $TP4_CA_DIR/ca.conf -extensions client_cert -in ~/cliente-tpfinal.csr -out ~/cliente-tpfinal.crt
openssl verify -CAfile /etc/ssl/tp4/cacert.pem -CRLfile /etc/ssl/tp4/crl.pem -crl_check -purpose sslclient ~/cliente-tpfinal.crt
```

Y en el cliente, traer el certificado propio y el de la CA:

```bash
scp reserved@192.168.56.101:~/cliente-tpfinal.crt reserved@192.168.56.101:/etc/ssl/tp4/cacert.pem ~/pki/
```

## 4. Apache

| Archivo de `apache/` | Ruta en el servidor | Función |
|---|---|---|
| `tpfinal-tls.inc` | `/etc/apache2/tpfinal-tls.inc` | Criptografía común a los dos sitios: TLS 1.2 y 1.3, `ECDHE-RSA-AES128-GCM-SHA256`, `TLS_AES_128_GCM_SHA256`, grupo X25519. |
| `secure-site.conf` | `/etc/apache2/sites-available/secure-site.conf` | Puerto 443 con mTLS (`SSLVerifyClient require`, CRL). Las directivas originales del TP4 quedan comentadas con `# TPFINAL`. |
| `secure-noauth.conf` | `/etc/apache2/sites-available/secure-noauth.conf` | Puerto 8443, mismo sitio y certificado, sin autenticación del cliente (`Listen 8443` incluido). |
| `servername.conf` | `/etc/apache2/conf-available/servername.conf` | `ServerName` global (evita el aviso AH00558). |
| `ports.conf` | `/etc/apache2/ports.conf` | Puertos por defecto de Ubuntu (80 y 443), sin cambios. |

```bash
sudo cp apache/tpfinal-tls.inc /etc/apache2/
sudo cp apache/secure-site.conf apache/secure-noauth.conf /etc/apache2/sites-available/
sudo cp apache/servername.conf /etc/apache2/conf-available/
sudo a2enmod ssl headers
sudo a2ensite secure-site secure-noauth && sudo a2enconf servername
sudo apache2ctl configtest && sudo systemctl reload apache2
sudo apache2ctl -S          # deben aparecer *:443 y *:8443 para secure-example.com
```

`SSLVerifyClient require` está a nivel de `<VirtualHost>` a propósito: dentro de un `<Directory>` Apache pediría el
certificado después del handshake (renegociación en 1.2, autenticación post-handshake en 1.3) y la forma del
intercambio cambiaría entre versiones.

## 5. Validación de los escenarios (en el cliente)

```bash
CA="--cacert $HOME/pki/cacert.pem --curves X25519"
T12="--tlsv1.2 --tls-max 1.2 --ciphers ECDHE-RSA-AES128-GCM-SHA256"
T13="--tlsv1.3 --tls13-ciphers TLS_AES_128_GCM_SHA256"
CERT="--cert $HOME/pki/cliente-tpfinal.crt --key $HOME/pki/cliente-tpfinal.key"
curl -sv $CA $T12        https://secure-example.com:8443/ -o /dev/null 2>&1 | grep -E 'SSL connection|HTTP/'
curl -sv $CA $T13        https://secure-example.com:8443/ -o /dev/null 2>&1 | grep -E 'SSL connection|HTTP/'
curl -sv $CA $T12 $CERT  https://secure-example.com/      -o /dev/null 2>&1 | grep -E 'SSL connection|HTTP/'
curl -sv $CA $T13 $CERT  https://secure-example.com/      -o /dev/null 2>&1 | grep -E 'SSL connection|HTTP/'
# Controles negativos: ambos deben fallar
curl -sv $CA --tlsv1.3 --tls13-ciphers TLS_AES_256_GCM_SHA384 https://secure-example.com:8443/ -o /dev/null   # suite no permitida
curl -sv $CA $T12 https://secure-example.com/ -o /dev/null                                                     # mTLS sin certificado
```

Los cuatro primeros deben negociar la suite AES-128-GCM esperada con X25519 y responder `200`.

## 6. Capturas descifradas (opcional)

```bash
mkdir -p ~/capturas && cd ~/capturas
export SSLKEYLOGFILE=~/capturas/keys.log
cap() { local f=$1 p=$2; shift 2
  tshark -q -i enp0s8 -f "host 192.168.56.101 and tcp port $p" -w "$f.pcapng" & local pid=$!
  sleep 2; curl -s $CA "$@" -o /dev/null; sleep 1; kill $pid; wait $pid; }
cap e1_tls12_solo-servidor 8443 $T12 https://secure-example.com:8443/
cap e2_tls13_solo-servidor 8443 $T13 https://secure-example.com:8443/
cap e3_tls12_mtls 443 $T12 $CERT https://secure-example.com/
cap e4_tls13_mtls 443 $T13 $CERT https://secure-example.com/
sudo tc qdisc add dev enp0s8 root netem delay 100ms     # repetir las 4 con sufijo _rtt100
sudo tc qdisc del dev enp0s8 root
unset SSLKEYLOGFILE
tshark -r e3_tls12_mtls_rtt100.pcapng -o tls.keylog_file:keys.log -Y tls -T fields \
       -e frame.number -e frame.time_relative -e _ws.col.Info
```

En Wireshark: *Preferences → Protocols → TLS → (Pre)-Master-Secret log filename* = `keys.log`, y
*Statistics → Flow Graph* para los diagramas.

**Importante:** netem se aplica **solo en el egreso del cliente**. Con 100 ms configurados en un único extremo el RTT
configurado es 100 ms; aplicarlo también en el servidor lo duplicaría.

## 7. Medición

```bash
cp medicion/medir.sh ~/ && chmod +x ~/medir.sh
~/medir.sh                      # N=200 repeticiones válidas + W=10 de calentamiento por nivel (variables N y W)
```

El script desactiva `SSLKEYLOGFILE`, sortea el orden de los niveles de RTT (0, 50 y 100 ms), registra antes de cada
nivel un `ping` de 10 paquetes y el estado de `tc qdisc` en el `.log`, ejecuta los cuatro escenarios en orden aleatorio
dentro de cada repetición y guarda una fila por handshake en `~/medicion/handshakes_<fecha>.csv`. Requiere `sudo` solo
para `tc`; la trampa `EXIT` retira netem aunque se interrumpa. La campaña original duró 8 min 30 s y no tuvo errores.

## 8. Análisis

```bash
cd ~/medicion && python3 analizar.py handshakes_*.csv
```

Probado con las versiones de Ubuntu 24.04 (pandas 2.1, SciPy 1.11, matplotlib 3.6). Salidas en `resultados/`:

| Archivo | Contenido |
|---|---|
| `tabla_estadisticos.csv` | Media, mediana, desvío, P95, IQR, mínimo, máximo y p de Shapiro-Wilk por escenario. |
| `pruebas_version.csv` | TLS 1.2 vs 1.3 por RTT y modo: U de Mann-Whitney, p, p de Holm, r biserial, diferencia de medianas con IC 95 % bootstrap y Hodges-Lehmann. |
| `pruebas_mtls.csv` | Ídem para mTLS vs solo servidor, por versión y RTT. |
| `rtt_observado.csv` | RTT configurado frente a observado (`time_connect`): mediana, P5, P95, mínimo y máximo. |
| `autocorrelacion.csv` | Autocorrelación de primer orden de cada escenario en el orden de ejecución. |
| `fig_boxplot_handshake.png`, `fig_ahorro_vs_rtt.png`, `fig_qqplots.png` | Figuras del informe. |
| `resumen.txt` | Resumen impreso por consola. |

Los valores p se exportan en **notación científica** (por ejemplo, `2.898e-66`) para que no se redondeen a `0.0`.

### Interpretación de la métrica

`handshake_ms = (time_appconnect − time_connect) × 1000` es la **latencia del handshake TLS observada desde el cliente**:
incluye los round-trips de TLS, la transmisión, el procesamiento criptográfico y de protocolo en ambos extremos y las
demoras del sistema operativo y de la virtualización. No mide exclusivamente el costo criptográfico. En TLS 1.3, además,
no incluye el trabajo que el servidor realiza después de recibir el `Finished` del cliente.

### Resultados esperados con el CSV incluido

- Ahorro mediano de TLS 1.3 (solo servidor): 0,12 / 50,72 / 100,70 ms con RTT configurado de 0 / 50 / 100 ms
  (mTLS: 0,79 / 51,43 / 101,63 ms).
- RTT observado (mediana de `time_connect`): 0,57 / 50,83 / 100,85 ms.
- Costo de mTLS: 3,09 a 3,27 ms en TLS 1.2 y 2,34 a 2,45 ms en TLS 1.3, sin crecer con el RTT.
- p de Holm de 2,898e-66 en los escenarios con RTT de 50 y 100 ms (separación completa, U = 40.000). Estos valores
  provienen de la aproximación normal y suponen observaciones independientes; como las mediciones de una misma campaña
  muestran autocorrelación positiva (0,12 a 0,43), deben leerse como indicativos.

Para una replicación más robusta se recomienda repetir `medir.sh` en varias campañas independientes (otro día, VMs
reiniciadas) y comparar los resultados entre campañas.
