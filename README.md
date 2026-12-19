# ADReach

**ADReach** est un outil d'audit Active Directory en lecture seule : il collecte les objets LDAP (utilisateurs, groupes, ordinateurs, OUs, GPO), reconstruit les relations d'appartenance et les ACL, puis calcule les chemins d'escalade de privilèges les plus courts vers les objets à forte valeur (`adminCount=1`, groupes privilégiés, comptes intégrés).

Créé par **Adegbola N. Léonard Durrell (`d4rkl0rd`)** pour les missions d'audit red team et les évaluations de sécurité interne autorisées.

## Fonctionnalités

- Collecte LDAP en lecture seule (`ldap://` / `ldaps://`, ports 389/636/3268/3269 uniquement).
- Modèle normalisé : utilisateurs, groupes, ordinateurs, OUs, GPO.
- Graphe orienté des relations :
  - appartenance aux groupes (`MemberOf`) ;
  - droits ACL : `GenericAll`, `WriteDACL`, `WriteOwner`, `GenericWrite`, `ForceChangePassword`, `GenericRead` ;
  - délégation (`msDS-AllowedToDelegateTo`) ;
  - contrôle d'accès `GenericAll` sur ordinateurs et utilisateurs.
- Détection des objets à forte valeur (`adminCount=1`, `Domain Admins`, `Enterprise Admins`, `Administrator`, `krbtgt`, etc.).
- Recherche de chemins jusqu'à une profondeur configurable (`--max-depth`).
- Sorties : texte lisible, JSON exploitable et rapport Markdown prêt pour un livrable.
- Export BloodHound-compatible (`ObjectType`, `Properties`, `ACLs`, `MemberOf`).
- Détection des références orphelines (`member` / `memberOf` non résolus).

## Installation

```bash
git clone https://github.com/Durrell-229/ADReach.git
cd ADReach
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Utilisation

### Collecter un domaine

Le mot de passe est lu depuis `ADREACH_PASSWORD` (recommandé) pour éviter qu'il apparaisse dans l'historique shell :

```bash
export ADREACH_PASSWORD='MotDePasse'
adreach collect \
  --server ldaps://dc01.corp.local \
  --base-dn "DC=corp,DC=local" \
  --username "audit@corp.local" \
  --output corp-data.json
```

### Calculer les chemins depuis un compte

```bash
adreach paths --input corp-data.json --from alice --format human
```

Vers une cible précise, en JSON ou Markdown :

```bash
adreach paths --input corp-data.json --from alice --to "Domain Admins" --max-depth 6 --format json -o report.json
adreach paths --input corp-data.json --from alice --to "Domain Admins" --max-depth 6 --format markdown -o report.md
```

### Exporter vers BloodHound

```bash
adreach export --input corp-data.json --output corp-bloodhound.json
```

## Démo hors ligne

Un domaine d'exemple est fourni dans `examples/sample-domain.json` :

```bash
adreach paths --input examples/sample-domain.json --from alice --format human
```

Sortie attendue : `alice` → `Helpdesk` → `Backup Admin`, puis chemin de deux sauts vers `Domain Admins`.

## Architecture

```
adreach/
├── adreach/
│   ├── model.py       # modèle ADObject normalisé
│   ├── collector.py   # collecte LDAP (ldap3)
│   ├── graph.py       # moteur de graphe et règles ACL
│   ├── report.py      # formatage human / JSON / Markdown
│   └── cli.py         # interface CLI
├── examples/
│   └── sample-domain.json
└── tests/
    └── test_adreach.py
```

## Tests

```bash
pytest
```

## Module d'exploitation (encadré)

Le module `exploit` transforme un chemin calculé en actions concrètes. Il est conçu pour un usage en mission autorisée, avec plusieurs garde-fous :

```bash
# 1) Planification uniquement (dry-run, aucune écriture LDAP)
adreach exploit --input corp-data.json --from alice --base-dn "DC=corp,DC=local"

# 2) Exécution confirmée et scopée
export ADREACH_PASSWORD='MotDePasseAdminCollecte'
adreach exploit --input corp-data.json --from alice \
  --server ldaps://dc01.corp.local \
  --base-dn "DC=corp,DC=local" \
  --username "audit@corp.local" \
  --new-password 'NouveauMotDePasse!2026' \
  --confirm --run --operator "audit-2026-01" \
  --audit-log audit-exploit.json
```

Garde-fous :

- **dry-run par défaut** : sans `--confirm --run`, seules les actions planifiées sont affichées ;
- **scope guard** : la source, chaque objet intermédiaire et la cible doivent être dans le `--base-dn` autorisé ;
- **write guard** : la session LDAP est ouverte en lecture seule sauf explicite `--confirm --run` ;
- **validation des entrées** : mots de passe, SPN et DNs filtrés avant construction des requêtes LDAP ;
- **journal d'audit** : chaque tentative est enregistrée (horodatage, opérateur, action, résultat).

Actions prises en charge :

- appartenance de groupe ;
- `ForceChangePassword` (reset de mot de passe) ;
- `GenericWrite` / `GenericAll` (SPN ou reset de mot de passe sur utilisateur) ;
- `WriteOwner` : prise de propriété de la cible (reconstruction du `nTSecurityDescriptor` avec le SID de l'opérateur, `--actor-sid` requis) ;
- `WriteDACL` : ajout d'une ACE sur la cible (propriété prise au préalable si nécessaire, droit configurable via `--right`, défaut `GENERIC_ALL`) ;
- lecture d'attributs ;
- délégation Kerberos : **plan généré** (`--delegation-target <spn>`) avec la commande `impacket-getST` exacte à exécuter manuellement — aucun ticket n'est demandé par ADReach.

Les modifications d'ACL (`WriteOwner` / `WriteDACL`) sauvegardent le descripteur original dans `executor.backups` et sont journalisées dans l'audit. Exemple :

```bash
adreach exploit --input corp-data.json --from reader --base-dn "DC=corp,DC=local" \
  --server ldaps://dc01.corp.local --username "reader@corp.local" \
  --actor-sid "S-1-5-21-...-1105" --right GENERIC_ALL \
  --confirm --run --operator "audit-2026-01" --audit-log audit-exploit.json
```

## Lab de test

Un serveur LDAP de laboratoire en Python pur (`lab/samba_ad_standalone.py`) reproduit un mini-domaine AD avec ACL pour tester toute la chaîne sans DC réel :

```bash
bash lab/run_lab_test.sh
```

Le script démarre le serveur sur `127.0.0.1:1389`, lance les tests unitaires et d'intégration, puis exécute `collect`, `paths`, `exploit` en dry-run et `exploit --confirm --run` avec journal d'audit.

Script complémentaire (optionnel) pour un vrai Samba AD dans Docker : `lab/lab_setup.sh`.

## Règles d'usage

ADReach est destiné **exclusivement** aux audits disposant d'une autorisation écrite préalable (périmètre, dates, comptes de collecte fournis par le client). L'outil est en lecture seule et ne modifie ni les ACL ni les objets du domaine.

## Licence

MIT — voir `LICENSE`.
