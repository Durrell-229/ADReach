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

## Règles d'usage

ADReach est destiné **exclusivement** aux audits disposant d'une autorisation écrite préalable (périmètre, dates, comptes de collecte fournis par le client). L'outil est en lecture seule et ne modifie ni les ACL ni les objets du domaine.

## Licence

MIT — voir `LICENSE`.
