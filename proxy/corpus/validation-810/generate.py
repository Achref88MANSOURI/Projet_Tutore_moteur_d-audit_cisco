"""Generate original synthetic scenarios; not production captures."""
from pathlib import Path
from itertools import product
import csv, hashlib
ROOT=Path(__file__).resolve().parent
FAMILIES=['simple','load_balancer','websocket','api_gateway','multi_vhost','spa_api','upstream_tls','grpc','cache','private_admin']

def make(family, transport, security, logging, limits):
    tls=transport!=0
    common=['worker_processes auto;','user nginx;','error_log /var/log/nginx/error.log '+('error' if logging==0 else 'info')+';','events { worker_connections 1024; }']
    h=['server_tokens '+('on' if security==0 else 'off')+';',f'keepalive_timeout {[75,15,8][security]}s;',f'send_timeout {[60,20,10][security]}s;',f'client_header_timeout {[60,15,10][limits]}s;',f'client_body_timeout {[60,15,10][limits]}s;',f'client_max_body_size {[32,8,1][limits]}m;', 'large_client_header_buffers 4 8k;']
    if logging==0: h+=['access_log off;']
    elif logging==1: h+=['access_log /var/log/nginx/access.log combined;']
    else: h+=["log_format detail '$remote_addr $remote_user $time_iso8601 $request $status $http_user_agent';",'access_log /var/log/nginx/access.log detail;']
    if tls: h+=['ssl_protocols '+('TLSv1 TLSv1.2' if security==0 else 'TLSv1.2 TLSv1.3' if security==1 else 'TLSv1.3')+';','ssl_session_cache shared:SSL:10m;','ssl_session_timeout 10m;','ssl_session_tickets '+('on' if security<2 else 'off')+';']
    if limits: h += [f'limit_req_zone $binary_remote_addr zone=clients:10m rate={[0,20,5][limits]}r/s;', 'limit_conn_zone $binary_remote_addr zone=connections:10m;']
    if family=='load_balancer': h+=['upstream application { least_conn; server 127.0.0.1:9001 max_fails=2 fail_timeout=10s; server 127.0.0.1:9002; server 127.0.0.1:9003 backup; keepalive 16; }']
    elif family=='websocket': h += ["map $http_upgrade $connection_upgrade { default upgrade; '' close; }"]
    elif family=='cache': h+=['proxy_cache_path /var/cache/nginx/lab levels=1:2 keys_zone=assets:10m max_size=100m inactive=10m;']
    elif family=='api_gateway': h += ['upstream api { server 127.0.0.1:9001; server 127.0.0.1:9002; }']
    if security:
        h+=['proxy_set_header Host $host;','proxy_set_header X-Real-IP $remote_addr;','proxy_set_header X-Forwarded-For '+('$proxy_add_x_forwarded_for' if security==1 else '$remote_addr')+';','proxy_set_header X-Forwarded-Proto $scheme;','proxy_hide_header X-Powered-By;','proxy_hide_header Server;']
    if limits: h += [f'limit_req zone=clients burst={[0,30,10][limits]} nodelay;',f'limit_conn connections {[0,50,10][limits]};']
    host=family.replace('_','-')+'.example.test'
    listen='listen 443 ssl;' if tls else 'listen 80;'
    if transport==2: h += [f'server {{ listen 80; server_name {host}; return 301 https://$host$request_uri; }}']
    s=[listen, f'server_name {host};']
    if tls: s+=['ssl_certificate /etc/nginx/certs/site.pem;','ssl_certificate_key /etc/nginx/certs/site.key;']
    if security==2:
        if tls: s += ["add_header Strict-Transport-Security 'max-age=31536000' always;"]
        s += ['add_header X-Content-Type-Options nosniff always;', 'add_header Referrer-Policy no-referrer always;',"add_header Content-Security-Policy \"default-src 'self'\" always;",r'location ~ /\. { deny all; return 404; }']
    if family=='simple': s += ['location / { proxy_pass http://127.0.0.1:9001; }']
    elif family=='load_balancer': s += ['location / { proxy_http_version 1.1; proxy_set_header Connection ""; proxy_pass http://application; }']
    elif family=='websocket': s += ['location / { proxy_pass http://127.0.0.1:9001; }','location /ws/ { proxy_pass http://127.0.0.1:9002; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_read_timeout 300s; }']
    elif family=='api_gateway': s += ['location /v1/ { proxy_pass http://api; }','location /auth/ { proxy_pass http://127.0.0.1:9003; proxy_connect_timeout 3s; }','location = /health { return 204; }']
    elif family=='multi_vhost':
        s+=['location / { proxy_pass http://127.0.0.1:9001; }']
        h += ['server { '+listen+' server_name second.example.test; '+('ssl_certificate /etc/nginx/certs/site.pem; ssl_certificate_key /etc/nginx/certs/site.key; ' if tls else '')+'location / { proxy_pass http://127.0.0.1:9002; } }']
    elif family=='spa_api': s += ['root /var/www/app;','location / { try_files $uri $uri/ /index.html; }','location /api/ { proxy_pass http://127.0.0.1:9001; }']
    elif family=='upstream_tls': s += ['location / { proxy_pass https://127.0.0.1:9443; proxy_ssl_server_name on; proxy_ssl_name backend.example.test; proxy_ssl_verify '+('off' if security==0 else 'on')+'; proxy_ssl_trusted_certificate /etc/nginx/certs/ca.pem; proxy_ssl_protocols '+('TLSv1.2' if security<2 else 'TLSv1.3')+'; '+('proxy_ssl_certificate /etc/nginx/certs/client.pem; proxy_ssl_certificate_key /etc/nginx/certs/client.key; ' if security==2 else '')+'}']
    elif family=='grpc': s += ['http2 on;','location / { grpc_pass grpc://127.0.0.1:50051; }']
    elif family=='cache': s += ['location /assets/ { proxy_cache assets; proxy_cache_valid 200 10m; proxy_pass http://127.0.0.1:9001; }','location / { proxy_pass http://127.0.0.1:9002; }']
    elif family=='private_admin': s += ['location / { proxy_pass http://127.0.0.1:9001; }','location /admin/ { '+(['allow all;','allow 10.0.0.0/8; deny all;','allow 192.0.2.0/24; deny all;'][security])+' proxy_pass http://127.0.0.1:9002; }']
    h += ['server {\n        '+'\n        '.join(s)+'\n    }']
    return '# Synthetic lab scenario; not a production capture.\n'+'\n'.join(common)+'\nhttp {\n    '+'\n    '.join(h)+'\n}\n'

def main():
    rows=[]
    for family in FAMILIES:
        for t,s,l,r in product(range(3), repeat=4):
            ident=f'{family}-{t}{s}{l}{r}'
            text=make(family,t,s,l,r)
            path=ROOT/'configs'/f'{ident}.conf'; path.parent.mkdir(exist_ok=True);path.write_text(text,encoding='utf-8',newline='\n')
            rows.append(dict(file=path.name,family=family,transport=['http','tls','redirect_tls'][t],security=['weak','intermediate','strict'][s],logging=['off','combined','detailed'][l],limits=['weak','moderate','strict'][r],origin='synthetic_lab',target='1.28.x intended; unverified',sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    assert len(rows)==810 and len({r['sha256'] for r in rows})==810
    with (ROOT/'manifest.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
if __name__=='__main__': main()
