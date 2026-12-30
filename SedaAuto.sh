#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
die(){ echo "ERROR: $*" >&2; exit 1; }
((EUID==0)) || die 'Run with sudo'
. /etc/os-release
case "$ID:$VERSION_ID" in ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;; *) die 'Use Ubuntu 22.04/24.04 or Debian 12/13';; esac
[[ -d /run/systemd/system ]] || die 'systemd required'

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-remove ca-certificates curl openssl iproute2
detect_ip(){
 local endpoint ip
 for endpoint in https://api.ipify.org https://checkip.amazonaws.com https://ipv4.icanhazip.com;do
  ip=$(curl -q -4fsS --noproxy '*' --max-time 8 --max-filesize 128 "$endpoint" 2>/dev/null) || continue
  ip=${ip%$'\r'}
  [[ $ip =~ ^[0-9.]{7,15}$ ]] && printf '%s\n' "$ip"
 done
 return 0
}
domain=${1:-}
if [[ -z $domain ]];then
 domain=$(detect_ip | sort | uniq -c | awk '$1>=2 {print $2}')
 [[ -n $domain ]] || die 'Could not confirm public IPv4 with two independent endpoints. Check outbound HTTPS or pass your public IPv4 explicitly.'
fi
[[ $domain =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || die 'Usage: sudo bash SedaAuto.sh PUBLIC_IPV4'
IFS=. read -r a b c d <<< "$domain"
((a>0 && a<224 && b<=255 && c<=255 && d<=255 && a!=10 && a!=127 && !(a==172 && b>=16 && b<=31) && !(a==192 && b==168) && !(a==169 && b==254) && !(a==100 && b>=64 && b<=127) && !(a==198 && (b==18 || b==19)) && !(a==192 && b==0 && (c==0 || c==2)) && !(a==198 && b==51 && c==100) && !(a==203 && b==0 && c==113))) || die 'Use a publicly routable IPv4'
echo "Public IPv4: $domain"
unset DOCKER_CONTEXT DOCKER_HOST UPLOAD DOWNLOAD DOMAIN COMPOSE_FILE COMPOSE_PROJECT_NAME
export DOCKER_HOST=unix:///var/run/docker.sock
dir=/opt/seda07
if [[ -e $dir || -L $dir ]];then
 [[ ! -L $dir && -f $dir/.seda-install && $(stat -c '%u:%a' "$dir") == 0:700 ]] || die 'Existing installation directory not managed by this installer'
 if [[ -f $dir/.env ]];then grep -Fxq "DOMAIN=$domain" "$dir/.env" || die 'Different address in existing installation'; fi
fi
if [[ ! -f $dir/.seda-install ]];then
 [[ -z $(ss -H -ltn '( sport = :80 or sport = :443 )') ]] || die 'Ports 80/443 in use. Existing web server left intact.'
fi
if ! command -v docker >/dev/null;then
 for pkg in containerd runc podman-docker; do
 if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed';then die "Existing $pkg detected. Install Docker with Compose separately.";fi
 done
 install -d -m 0755 /etc/apt/keyrings
 url=https://download.docker.com/linux/$ID
 curl -fsSL "$url/gpg" -o /etc/apt/keyrings/seda-docker.asc
 chmod 644 /etc/apt/keyrings/seda-docker.asc
 echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/seda-docker.asc] $url $VERSION_CODENAME stable" > /etc/apt/sources.list.d/seda-docker.list
 apt-get update
 apt-get install -y --no-remove docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
docker compose version >/dev/null || die 'Existing Docker requires Compose v2 or newer'
systemctl enable --now docker
docker info >/dev/null
if [[ ! -f $dir/.seda-install ]];then
 [[ -z $(docker ps -aq --filter label=com.docker.compose.project=seda07) && -z $(docker volume ls -q --filter name=^seda07_) ]] || die 'Existing seda07 resources detected'
 install -d -m 700 "$dir"
 touch "$dir/.seda-install"
fi
cd "$dir"
umask 077
if [[ ! -f .env ]];then
 up=$(openssl rand -hex 32)
 down=$(openssl rand -hex 32)
 printf 'DOMAIN=%s\nUPLOAD=%s\nDOWNLOAD=%s\n' "$domain" "$up" "$down" > .env.tmp
 mv .env.tmp .env
fi
chmod 600 .env
for key in UPLOAD DOWNLOAD;do grep -Eq "^$key=[a-f0-9]{64}$" .env || die "Invalid $key";done
cat > relay.py <<'END_SEDA'
import os,re,secrets,sqlite3,json,contextlib
upload,download=os.environ['UPLOAD'],os.environ['DOWNLOAD']
assert upload!=download and all(re.fullmatch('[a-f0-9]{64}',s) for s in (upload,download))
def app(e,start):
 def reply(status,data=b''):
  start(status,[('Content-Type','application/octet-stream'),('Content-Length',str(len(data))),('Cache-Control','no-store')])
  return [data]
 method,path=e['REQUEST_METHOD'],e['PATH_INFO']
 root='/v1/batches'
 token=upload if method=='POST' else download
 if not secrets.compare_digest(e.get('HTTP_AUTHORIZATION','').encode(),'Bearer '.encode()+token.encode()):return reply('403 Forbidden')
 with contextlib.closing(sqlite3.connect(os.getenv('DATABASE','/data/store.db'),timeout=15)) as db:
  db.execute('create table if not exists packets(id text primary key,content blob)')
  if path==root and method=='POST':
   size=e.get('CONTENT_LENGTH','')
   if not size.isdigit() or not 1<=int(size)<=6000000:return reply('413 Payload Too Large')
   b=e['wsgi.input'].read(int(size))
   if len(b)!=int(size) or not re.fullmatch(rb'[A-Za-z0-9_-]{1,512}\.[A-Za-z0-9_-]{512}\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{22}',b):return reply('400 Bad Request')
   uid=secrets.token_hex(16)
   with db:
    db.execute('begin immediate')
    if db.execute('select count(*) from packets').fetchone()[0]>=500:return reply('507 Insufficient Storage')
    db.execute('insert into packets values(?,?)',(uid,b))
   return reply('201 Created',uid.encode())
  if path==root and method=='GET':return reply('200 OK',json.dumps([r[0] for r in db.execute('select id from packets order by rowid desc')]).encode())
  if re.fullmatch(root+'/[a-f0-9]{32}',path):
   uid=path.split('/')[-1]
   if method=='GET':
    row=db.execute('select content from packets where id=?',(uid,)).fetchone()
    if row:return reply('200 OK',row[0])
   if method=='DELETE':
    with db:db.execute('delete from packets where id=?',(uid,))
    return reply('204 No Content')
 return reply('404 Not Found')
END_SEDA
cat > Dockerfile <<'END_SEDA'
FROM python:3.13-slim
RUN pip install --no-cache-dir 'gunicorn>=23,<27' && mkdir /data && chown 10001 /data
WORKDIR /app
COPY --chmod=0644 relay.py .
USER 10001
CMD ["gunicorn","--bind","0.0.0.0:8000","--workers","2","--timeout","60","relay:app"]
END_SEDA
mkdir -p challenges certs
chmod 755 challenges
cat > http.conf <<'END_SEDA'
server {
 listen 80 default_server;
 location ^~ /.well-known/acme-challenge/ { root /web; }
 location / { return 404; }
}
END_SEDA
cat > https.conf <<'END_SEDA'
server {
 listen 443 ssl default_server;
 ssl_protocols TLSv1.2 TLSv1.3;
 ssl_certificate /etc/letsencrypt/live/seda/fullchain.pem;
 ssl_certificate_key /etc/letsencrypt/live/seda/privkey.pem;
 client_max_body_size 6m;
 location /v1/ {
  resolver 127.0.0.11 valid=15s ipv6=off;
  set $backend relay:8000;
  proxy_pass http://$backend;
 }
 location / { return 404; }
}
END_SEDA
cat > compose.yaml <<'END_SEDA'
services:
  relay:
    build: .
    command: ["gunicorn","--bind","0.0.0.0:8000","--workers","2","--timeout","60","relay:app"]
    environment:
      UPLOAD: ${UPLOAD:?}
      DOWNLOAD: ${DOWNLOAD:?}
    volumes: ["packets:/data"]
    restart: unless-stopped
  challenge:
    image: nginx:stable-alpine
    ports: ["80:80"]
    volumes: ["./http.conf:/etc/nginx/conf.d/default.conf:ro","./challenges:/web:ro"]
    restart: unless-stopped
  proxy:
    image: nginx:stable-alpine
    ports: ["443:443"]
    volumes: ["./https.conf:/etc/nginx/conf.d/default.conf:ro","./certs:/etc/letsencrypt:ro"]
    restart: unless-stopped
volumes:
  packets:
END_SEDA
cat > .dockerignore <<'END_SEDA'
*
!relay.py
!Dockerfile
END_SEDA

docker compose -p seda07 up -d challenge
docker run --rm -v "$dir/certs:/etc/letsencrypt" -v "$dir/challenges:/web" certbot/certbot:latest certonly --non-interactive --agree-tos --register-unsafely-without-email --preferred-profile shortlived --webroot -w /web --cert-name seda --ip-address "$domain" --keep-until-expiring
docker compose -p seda07 up -d --build
docker compose -p seda07 exec -T proxy nginx -s reload
cat > /etc/systemd/system/seda07-renew.service <<'UNIT'
[Unit]
Description=Renew Seda IP certificate
After=docker.service network-online.target
Requires=docker.service
[Service]
Type=oneshot
WorkingDirectory=/opt/seda07
ExecStart=/usr/bin/docker run --rm -v /opt/seda07/certs:/etc/letsencrypt -v /opt/seda07/challenges:/web certbot/certbot:latest renew --cert-name seda --non-interactive
ExecStartPost=/usr/bin/docker compose -p seda07 exec -T proxy nginx -s reload
UNIT
cat > /etc/systemd/system/seda07-renew.timer <<'UNIT'
[Unit]
Description=Check Seda certificate twice daily
[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=1800
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now seda07-renew.timer
echo 'Waiting for trusted HTTPS and relay (several minutes)...'
for attempt in {1..36};do
 code=$(curl -q -s --noproxy '*' --connect-to "$domain:443:127.0.0.1:443" --max-time 4 -o /dev/null -w '%{http_code}' "https://$domain/v1/batches" || true)
 if [[ $code == 403 ]] && docker compose -p seda07 exec -T relay python -c 'import urllib.request,os,json; r=urllib.request.Request("http://127.0.0.1:8000/v1/batches",headers={"Authorization":"Bearer "+os.environ["DOWNLOAD"]}); assert isinstance(json.load(urllib.request.urlopen(r,timeout=4)),list)'; then
 echo "Seda ready. Keep these values private."
 echo "Server URL = https://$domain"
 grep -E '^(UPLOAD|DOWNLOAD)=' .env
 exit 0
 fi
 sleep 5
done
die 'Not ready. Check public IPv4, firewall and logs: sudo docker compose -f /opt/seda07/compose.yaml logs --tail 50'
