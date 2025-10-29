# 🚀 UdpReflectorCheck


## 📋 Description

**UdpReflectorCheck** est un scanner de sécurité pour détecter les services UDP mal configurés pouvant être exploités pour des attaques par amplification/réflexion DDoS. Il teste les services courants (Memcached, NTP, DNS, SNMP) et mesure leur facteur d'amplification.

Développé par **Ayi NEDJIMI**.


## ✨ Fonctionnalités

- Détection de services UDP réflexifs:
  - **Memcached** (port 11211) - Facteur jusqu'à 51000x
  - **NTP** (port 123) - Facteur jusqu'à 557x
  - **DNS** (port 53) - Facteur jusqu'à 179x
  - **SNMP** (port 161) - Facteur jusqu'à 650x
- Mesure automatique du facteur d'amplification
- Classification du niveau de risque
- Support IP unique ou plages CIDR (simplifié)
- Export des résultats en CSV UTF-8
- Logging détaillé dans %TEMP%


## 📌 Prérequis

- Windows 10/11 ou Windows Server 2016+
- Visual Studio Build Tools ou MSVC compilateur
- Winsock2 (inclus dans Windows)


## Compilation

Utilisez le script `go.bat` fourni:

```batch
go.bat
```

Ou compilez manuellement:

```batch
cl.exe /EHsc /std:c++17 /DUNICODE /D_UNICODE UdpReflectorCheck.cpp ^
/Fe:UdpReflectorCheck.exe /link user32.lib comctl32.lib ws2_32.lib
```


## 🚀 Utilisation

1. Lancer UdpReflectorCheck.exe
2. Entrer l'adresse IP cible (ou plage future)
3. Sélectionner les services à tester
4. Cliquer sur "Scanner"
5. Consulter les résultats et niveaux de risque
6. Optionnel: Exporter en CSV


## Interface

### Contrôles

- **Adresse IP / Plage**: IP cible à tester
- **Services à tester**: Checkboxes pour chaque service
  - Memcached (11211)
  - NTP (123)
  - DNS (53)
  - SNMP (161)
- **Scanner**: Démarre les tests
- **Exporter CSV**: Sauvegarde les résultats

### Colonnes ListView

| Colonne | Description |
|---------|-------------|
| Adresse IP | IP du service vulnérable |
| Port | Port UDP du service |
| Service | Nom du service détecté |
| Facteur Amplification | Ratio réponse/requête (ex: 100x) |
| Risque | Niveau de risque (MINIMAL à CRITIQUE) |

### Niveaux de risque

- **CRITIQUE**: Facteur ≥ 100x
- **ÉLEVÉ**: Facteur ≥ 50x
- **MOYEN**: Facteur ≥ 10x
- **FAIBLE**: Facteur ≥ 2x
- **MINIMAL**: Facteur < 2x


## Logs

Les logs sont stockés dans:
```
%TEMP%\WinTools_UdpReflectorCheck_log.txt
```


## Vulnérabilités détectées

### Memcached (port 11211)
- Probe: "stats\r\n"
- Facteur typique: 10000-51000x
- Mitigation: Désactiver UDP, utiliser firewall

### NTP (port 123)
- Probe: Mode 7 monlist request
- Facteur typique: 100-557x
- Mitigation: Désactiver monlist, mettre à jour NTP

### DNS (port 53)
- Probe: ANY query pour root
- Facteur typique: 28-179x
- Mitigation: Rate limiting, désactiver récursion publique

### SNMP (port 161)
- Probe: GetBulkRequest
- Facteur typique: 6-650x
- Mitigation: Changer community string, ACL


## 🚀 Cas d'usage

- **Audit de sécurité réseau**: Identifier services mal configurés
- **Prévention DDoS**: Détecter vecteurs d'amplification avant exploitation
- **Conformité**: Vérifier durcissement des serveurs
- **Réponse incident**: Analyser infrastructure après attaque


## 🔒 Sécurité & Éthique

**AVERTISSEMENT CRITIQUE**: Cet outil peut être utilisé à des fins malveillantes.

- **UNIQUEMENT** sur vos propres réseaux ou avec autorisation écrite
- **NE JAMAIS** scanner l'internet public
- **NE JAMAIS** utiliser pour lancer des attaques DDoS
- Violation de lois dans de nombreux pays (Computer Fraud and Abuse Act, etc.)
- Utilisation légitime: audit de sécurité interne uniquement
- Documentez toutes les utilisations pour conformité


## Limitations

- Parser CIDR simplifié (implémentation basique)
- Probes UDP peuvent être bloqués par firewalls
- Faux positifs possibles selon configuration réseau
- Timeout fixe (2 secondes)
- Pas de retry automatique
- Un seul thread (pas de scan parallèle multi-IP)


## Recommandations de remédiation

Si des services sont détectés:

1. **Memcached**: Désactiver protocole UDP (-U 0) ou bind sur localhost
2. **NTP**: Désactiver monlist, activer rate limiting
3. **DNS**: Implémenter Response Rate Limiting (RRL), restreindre récursion
4. **SNMP**: Changer community strings, activer SNMPv3, ACL strictes


## Support

Pour toute question ou suggestion:
- Auteur: Ayi NEDJIMI
- Projet: WinToolsSuite


## 📄 Licence

MIT License - Copyright (c) 2025 Ayi NEDJIMI

**Clause de non-responsabilité**: L'auteur décline toute responsabilité en cas d'utilisation malveillante ou illégale de cet outil.


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>