# 🔒 OWASP Top 10 2025 Security Scanner

Un outil complet de test de sécurité web basé sur l'OWASP Top 10 2025. Analyse les applications web pour détecter les vulnérabilités les plus critiques.

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%202025-red.svg)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-FF4B4B.svg)

## 🖥️ Interface Web (Streamlit)

Lance l'interface graphique moderne :

```bash
# Lancer l'interface
streamlit run app.py

# Ou utiliser le script
chmod +x run_app.sh
./run_app.sh
```

L'interface s'ouvrira sur http://localhost:8501

### Fonctionnalités de l'interface :
- 🎯 Configuration facile de la cible
- 📋 Sélection des tests à exécuter
- 📊 Dashboard avec score de sécurité
- 📥 Export des rapports HTML/JSON
- 🎨 Thème dark moderne

## 📋 Catégories testées

| ID | Catégorie | Sévérité |
|----|-----------|----------|
| A01 | Broken Access Control | 🔴 CRITICAL |
| A02 | Security Misconfiguration | 🟠 HIGH |
| A03 | Software Supply Chain Failures | 🟠 HIGH |
| A04 | Cryptographic Failures | 🔴 CRITICAL |
| A05 | Injection | 🔴 CRITICAL |
| A06 | Insecure Design | 🟠 HIGH |
| A07 | Authentication Failures | 🔴 CRITICAL |
| A08 | Software or Data Integrity Failures | 🟠 HIGH |
| A09 | Security Logging and Alerting Failures | 🟡 MEDIUM |
| A10 | Mishandling of Exceptional Conditions | 🟡 MEDIUM |

## 🚀 Installation

```bash
# Cloner le repository
cd owasp-scanner

# Créer un environnement virtuel (recommandé)
python3 -m venv venv
source venv/bin/activate  # Linux/macOS
# ou
.\venv\Scripts\activate  # Windows

# Installer les dépendances
pip install -r requirements.txt
```

## 💻 Utilisation

### Scan basique

```bash
python scanner.py https://example.com
```

### Options avancées

```bash
# Scanner uniquement certaines catégories
python scanner.py https://example.com --tests A01 A05 A07

# Générer un rapport HTML
python scanner.py https://example.com --output report.html --format html

# Générer un rapport JSON
python scanner.py https://example.com --output report.json --format json

# Mode verbose avec timeout personnalisé
python scanner.py https://example.com --verbose --timeout 30

# Désactiver la vérification SSL (pour les environnements de test)
python scanner.py https://example.com --no-ssl-verify

# Ajouter des headers personnalisés
python scanner.py https://example.com --headers "Authorization:Bearer token123"

# Ajouter des cookies
python scanner.py https://example.com --cookies "session=abc123;user=test"
```

### Toutes les options

```
usage: scanner.py [-h] [--tests {A01,...} ...] [--output OUTPUT] 
                  [--format {html,json,txt}] [--timeout TIMEOUT] 
                  [--verbose] [--no-ssl-verify] [--user-agent USER_AGENT]
                  [--cookies COOKIES] [--headers HEADERS] target

Arguments:
  target                    URL cible à scanner

Options:
  -h, --help               Afficher l'aide
  --tests, -t              Catégories spécifiques à tester (ex: A01 A05 A07)
  --output, -o             Fichier de sortie pour le rapport
  --format, -f             Format du rapport (html, json, txt)
  --timeout                Timeout des requêtes en secondes (défaut: 10)
  --verbose, -v            Activer le mode verbose
  --no-ssl-verify          Désactiver la vérification SSL
  --user-agent             User-Agent personnalisé
  --cookies                Cookies (format: key1=value1;key2=value2)
  --headers                Headers personnalisés (format: Header1:Value1,Header2:Value2)
```

## 📊 Formats de sortie

### Console (défaut)
Affichage coloré avec tableau récapitulatif et détails des vulnérabilités.

### HTML (`--format html`)
Rapport interactif et moderne avec:
- Score de sécurité global
- Niveau de risque
- Détails par catégorie
- Preuves et remédiations

### JSON (`--format json`)
Format structuré pour intégration CI/CD:
```json
{
  "meta": {
    "target_url": "https://example.com",
    "scan_start": "2025-01-06T10:00:00",
    "duration_seconds": 45.2
  },
  "summary": {
    "risk_level": "MEDIUM",
    "security_score": 72,
    "total_findings": 5
  },
  "results": { ... }
}
```

### TXT (`--format txt`)
Rapport texte simple pour archivage ou email.

## 🔍 Tests effectués

### A01 - Broken Access Control
- Chemins sensibles accessibles
- Directory traversal
- Méthodes HTTP dangereuses
- IDOR (Insecure Direct Object Reference)
- CORS misconfiguration
- Fichiers robots.txt/sitemap

### A02 - Security Misconfiguration
- Headers de sécurité manquants
- Information disclosure
- Messages d'erreur verbose
- Directory listing
- Pages par défaut
- Endpoints de debug
- Configuration SSL/TLS

### A03 - Supply Chain Failures
- Subresource Integrity (SRI)
- Bibliothèques JavaScript vulnérables
- Mixed content
- Fichiers package exposés

### A04 - Cryptographic Failures
- HTTPS enforcement
- Certificat SSL valide
- Versions TLS obsolètes
- Cipher suites faibles
- Données sensibles exposées
- HSTS configuration

### A05 - Injection
- SQL Injection
- Cross-Site Scripting (XSS)
- Command Injection
- Header Injection (CRLF)
- Template Injection (SSTI)
- LDAP/XPath/NoSQL Injection

### A06 - Insecure Design
- Rate limiting
- CAPTCHA
- Politique de mot de passe
- Énumération de comptes
- Gestion des sessions
- Questions de sécurité

### A07 - Authentication Failures
- Sécurité de la page de login
- Cookies de session
- Fonctionnalité de logout
- Reset de mot de passe
- Support MFA
- Credentials exposés

### A08 - Integrity Failures
- Subresource Integrity
- Risques de désérialisation
- Fichiers CI/CD exposés
- Mécanismes de mise à jour
- Signature de code

### A09 - Logging Failures
- Configuration du logging
- Headers de reporting
- Fichiers de log exposés
- Endpoints de monitoring
- security.txt

### A10 - Exceptional Conditions
- Gestion des erreurs
- Timeout handling
- Limites d'input
- Exhaustion de ressources
- Fail-open behavior
- Gestion Unicode/Null byte

## ⚠️ Avertissement légal

**Cet outil est destiné UNIQUEMENT à des fins éducatives et de test autorisé.**

- N'utilisez cet outil que sur des systèmes que vous possédez ou pour lesquels vous avez une autorisation explicite de test.
- L'utilisation non autorisée contre des systèmes tiers est illégale.
- Les auteurs déclinent toute responsabilité pour une utilisation abusive.

## 📝 Exemple de sortie

```
   ██████  ██     ██  █████  ███████ ██████      ███████  ██████  █████  ███    ██ ███    ██ ███████ ██████  
  ██    ██ ██     ██ ██   ██ ██      ██   ██     ██      ██      ██   ██ ████   ██ ████   ██ ██      ██   ██ 
  ██    ██ ██  █  ██ ███████ ███████ ██████      ███████ ██      ███████ ██ ██  ██ ██ ██  ██ █████   ██████  
  ██    ██ ██ ███ ██ ██   ██      ██ ██               ██ ██      ██   ██ ██  ██ ██ ██  ██ ██ ██      ██   ██ 
   ██████   ███ ███  ██   ██ ███████ ██          ███████  ██████ ██   ██ ██   ████ ██   ████ ███████ ██   ██ 

                           ═══════ TOP 10 2025 EDITION ═══════

╭─────────────────── Scan Configuration ───────────────────╮
│ Target: https://example.com                              │
│ Started: 2025-01-06 10:00:00                            │
│ Tests: All 10 categories                                 │
╰──────────────────────────────────────────────────────────╯

┏━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━┓
┃ ID   ┃ Category                             ┃ Severity   ┃ Findings ┃ Status     ┃ Score  ┃
┡━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━┩
│ A01  │ Broken Access Control                │ CRITICAL   │ 2        │ ✓ Done     │ 75/100 │
│ A02  │ Security Misconfiguration            │ HIGH       │ 3        │ ✓ Done     │ 60/100 │
│ ...  │ ...                                  │ ...        │ ...      │ ...        │ ...    │
└──────┴──────────────────────────────────────┴────────────┴──────────┴────────────┴────────┘
```

## 🛠️ Intégration CI/CD

```yaml
# Exemple pour GitHub Actions
- name: Security Scan
  run: |
    pip install -r requirements.txt
    python scanner.py ${{ secrets.TARGET_URL }} --format json --output results.json
    
- name: Upload Results
  uses: actions/upload-artifact@v3
  with:
    name: security-report
    path: results.json
```

## 📄 License

MIT License - voir le fichier LICENSE pour plus de détails.

## 🤝 Contribution

Les contributions sont les bienvenues ! N'hésitez pas à ouvrir une issue ou une pull request.

---

**Made with ❤️ for the security community**

