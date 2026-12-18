"""Build reviewable Phase 4 tables from measured campaigns and explicit criteria."""
import csv
from pathlib import Path
import sys

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE.parents[1] / 'proxy'))
from nginx_proxy.audit.engine import CATALOG
from nginx_proxy.audit.dependencies import DEPENDENCIES, HTTP_PROXY_ONLY

OUT=BASE/'docs/phase4'
# Original project paraphrases of the reviewed CIS procedures, not CIS text.
# scope, applicability, bounded static PASS, established static FAIL, review limit
CRITERIA={
 '1.1.1':('système','toujours','aucun','aucun','version déclarée sans preuve nginx -V'),
 '1.2.1':('système','toujours','aucun','aucun','repositories absents du contrat'),
 '1.2.2':('système','toujours','aucun','aucun','état des mises à jour absent'),
 '2.1.1':('main','toujours','aucun','aucun','nécessité et compilation des modules non prouvées'),
 '2.2.1':('main','toujours','aucun','user explicitement root','UID groupes sudo non prouvés'),
 '2.2.2':('système','toujours','aucun','aucun','verrouillage du compte non prouvé'),
 '2.2.3':('système','toujours','aucun','aucun','shell du compte non prouvé'),
 '2.3.1':('système','toujours','aucun','aucun','propriétaires non prouvés'),
 '2.3.2':('système','toujours','aucun','aucun','permissions de configuration non prouvées'),
 '2.3.3':('système','toujours','aucun','aucun','permissions et propriétaire PID non prouvés'),
 '2.4.1':('server/listeners','écoutes présentes','aucun','aucun','ports approuvés et sockets actifs requis'),
 '2.4.2':('server/listener_groups','groupes d’écoute','aucun','aucun','catch-all et tests des hôtes inconnus requis'),
 '2.4.3':('server/location','HTTP y compris WebSocket et gRPC','0 < keepalive <= 10 s','durée connue nulle ou > 10 s','valeur ou héritage non résolu'),
 '2.4.4':('server/location','HTTP y compris WebSocket et gRPC','0 < send_timeout <= 10 s','durée connue nulle ou > 10 s','valeur ou héritage non résolu'),
 '2.5.1':('server/location','HTTP','server_tokens off','valeur connue on/build ou défaut on','autre valeur ou effet d’extension non qualifié'),
 '2.5.2':('server/location','HTTP','aucun','aucun','contenu et réponses des pages nécessaires'),
 '2.5.3':('location','HTTP','aucun','aucun','sélection des locations et requêtes de test nécessaires'),
 '2.5.4':('routes proxy HTTP','ngx_http_proxy_module','Server et X-Powered-By masqués sans pass prioritaire','masquage requis absent ou annulé','autres modules ou réponses backend non qualifiés'),
 '3.1':('http et server/location','HTTP','format actif unique avec les six variables requises','aucun','format absent/ambigu ou collecte réelle non prouvée'),
 '3.2':('server/location','HTTP et routes','destination observée non conditionnelle non nulle','off ou /dev/null hérité de http/server sur route','exception locale et criticité à justifier; destinations réelles non prouvées'),
 '3.3':('main/http/server/location','HTTP','niveau info et destination locale statique observés','destinations toutes nulles ou niveaux tous crit/alert/emerg','autres niveaux et écriture réelle à vérifier'),
 '3.4':('routes proxy HTTP','ngx_http_proxy_module','X-Real-IP remote_addr et X-Forwarded-For reconnu','en-têtes requis absents ou valeurs statiques non conformes','gRPC/autres modules et confiance de la chaîne à vérifier'),
 '4.1.1':('server','listeners HTTP clair','redirection https explicite reconnue','aucun','routage fonctionnel et exceptions non prouvés'),
 '4.1.2':('server TLS','TLS entrant; NA si absence prouvée','certificat et clé statiques référencés','aucun','contenu chaîne validité et correspondance non prouvés'),
 '4.1.3':('système','clés privées','aucun','aucun','permissions des clés non prouvées'),
 '4.1.4':('server TLS et routes HTTPS','TLS entrant et TLS upstream; NA si absence de TLS établie','TLSv1.3 exclusif à chaque liaison qualifiée','liste connue différente de TLSv1.3 exclusif','SNI/bibliothèque ambiguë ou TLS gRPC/dynamique non qualifié'),
 '4.1.5':('server TLS','TLS entrant; NA si absence prouvée','TLSv1.3 exclusif et préférence serveur off (défaut documenté accepté)','protocole connu non exclusif ou préférence on','paramètres effectifs ou suites négociées non prouvés; aucune liste proxy_ssl_ciphers inventée'),
 '4.1.6':('server TLS et routes HTTPS','TLS concerné; NA si TLS1.3 exclusif ou absence TLS prouvée','aucun; produit NA dans le cas qualifié','aucun','TLS ancien ou paramètres non qualifiés; aucun contenu DH lu'),
 '4.1.7':('server TLS hors rejet','TLS entrant; NA si absence prouvée','stapling on verify on CA et resolver statiques','un des quatre paramètres requis manque ou est désactivé','réponse OCSP et certificats non prouvés'),
 '4.1.8':('server/location TLS hors rejet','TLS entrant; NA si absence prouvée','HSTS unique max-age >= 31536000 includeSubDomains always','HSTS connu mais incomplet ou âge insuffisant','HSTS absent/multiple/dynamique; réponses réelles requises'),
 '4.1.9':('routes proxy HTTP','backend HTTP/HTTPS qualifié','certificat et clé client statiques','backend HTTP clair ou paire requise absente','paire dynamique/autres modules ou authentification côté backend non prouvés'),
 '4.1.10':('routes proxy HTTP','backend HTTP/HTTPS qualifié','verify on CA et nom explicites statiques','backend HTTP clair ou paramètre requis absent/désactivé','CA/nom dynamique ou identité/chaîne réellement acceptée non prouvée'),
 '4.1.11':('server TLS','TLS entrant; NA si absence prouvée','tickets on explicite/hérité ou défaut documenté','tickets off','sessions du default_server non qualifiées ou reprise non prouvée'),
 '5.1.1':('routes HTTP/gRPC','couche accès HTTP','fermeture deny all dans ACL ordonnée sans satisfy any','aucun','politique CIDR sources et autres méthodes d’accès à vérifier'),
 '5.1.2':('routes et limit_except','couche méthodes HTTP','aucun','aucun','méthodes approuvées et tests actifs requis'),
 '5.2.1':('server et body/send en location','couche client HTTP','délais explicites positifs <= 20 s (indicateur borné)','aucun','seuils indicatifs et exceptions applicatives à justifier'),
 '5.2.2':('http/server/location','couche client HTTP','limite globale explicite non nulle; projections identiques','limite globale manquante/nulle ou surcharge nulle selon critère historique','justification des surcharges et besoins métier requis'),
 '5.2.3':('server','en-têtes client HTTP','4 x 8k explicite ou défaut documenté','aucun','écart au défaut à justifier ou sélection non résolue'),
 '5.2.4':('http zones et routes HTTP/gRPC','couche limit_conn','zone liée à IP et limite positive reconnues','dry_run on','seuil clé IP contexte et charge réels à valider'),
 '5.2.5':('http zones et routes HTTP/gRPC','couche limit_req','zone liée à IP et rate positive reconnues','dry_run on','seuil burst endpoint et charge réels à valider'),
}


def write_csv(path, rows):
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)


def main():
    assert set(CRITERIA)==set(DEPENDENCIES)=={c['id'] for c in CATALOG}
    controls=[]
    for rule in CATALOG:
        id=rule['id']; scope,app,passed,failed,review=CRITERIA[id]
        controls.append(dict(cis_id=id,level=rule['level'],printed_page=rule['page'],
                             normalized_dependencies=';'.join(DEPENDENCIES[id]),contexts=scope,
                             contract_fields='scopes;facts;unknown;diagnostics;includes;target_version;declared_completeness;include_resolution'+(';listener_groups' if 'listen' in DEPENDENCIES[id] else ''),
                             applicability=app,static_PASS=passed,static_FAIL=failed,
                             NEEDS_REVIEW=review,additional_evidence=rule['additional_evidence'],
                             final_PASS_allowed=id in {'2.4.3','2.4.4','5.2.3'},
                             other_upstream_modules='NEEDS_REVIEW' if id in HTTP_PROXY_ONLY else 'per_control',
                             reference='CIS 3.1.0 DEU/GER: procedure reviewed locally; original paraphrase'))
    write_csv(OUT/'CONTROL_DEPENDENCIES.csv',controls)
    stages={}
    for stage in ('baseline','4A','4B','4C'):
        with (OUT/f'{stage}_RESULTS.csv').open(encoding='utf-8',newline='') as f:
            stages[stage]={r['file']:r for r in csv.DictReader(f)}
    assert all(set(rows)==set(stages['baseline']) for rows in stages.values())
    compared=[]
    for filename,before in stages['baseline'].items():
        row={'file':filename,'family':before['family'],'sha256':before['sha256']}
        for stage,rows in stages.items():
            assert rows[filename]['sha256']==before['sha256']
            for key in ('status','facts','unknown','diagnostics','parity','PASS','FAIL','NEEDS_REVIEW','NOT_APPLICABLE'):
                row[f'{stage}_{key}']=rows[filename].get(key,'NOT_PRODUCED')
        compared.append(row)
    write_csv(OUT/'BEFORE_AFTER_RESULTS.csv',compared)
    print(f'{len(controls)} control dependencies; {len(compared)} unchanged corpus digests compared.')


if __name__=='__main__':
    main()
