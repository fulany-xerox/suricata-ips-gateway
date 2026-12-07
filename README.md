# suricata-ips-gateway
ids/ips suricata nfqueue and evebox
#  Passerelle de Sécurité Linux Inline IDS/IPS (Suricata 8.0 · NFQUEUE · EveBox)

Conception, déploiement et validation d'une passerelle de sécurité réseau autonome sous Linux capable d'opérer en mode détection passive (**IDS**) puis en prévention active en ligne (**IPS**) avec supervision centralisée (**SIEM**).

##  Architecture & Topologie Réseau

L'infrastructure repose sur un laboratoire isolé à trois nœuds segmentés par une passerelle Linux assurant le routage IPv4 (`ip_forward`) et l'inspection approfondie des paquets :

| Nœud | Rôle | Sous-réseau | Adresse IP |
| :--- | :--- | :--- | :--- |
| **VM 1** | Machine Attaquant (Kali/Ubuntu) | `NET_ATTACK` (`192.168.10.0/24`) | `192.168.10.2` |
| **VM 2** | Passerelle Suricata IDS/IPS | `NET_ATTACK` / `NET_TARGET` | `192.168.10.1` \| `192.168.20.1` |
| **VM 3** | Serveur Cible (Apache2 & OpenSSH) | `NET_TARGET` (`192.168.20.0/24`) | `192.168.20.2` |

##  Signatures Suricata Personnalisées (`local.rules`)

Trois signatures sur mesure couvrant les couches 4 et 7 du modèle OSI ont été rédigées et mappées sur le référentiel **MITRE ATT&CK** :

| SID | Scénario d'attaque | Couche OSI | Technique MITRE ATT&CK | Seuil (`threshold`) | Mode IDS | Mode IPS |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1000001** | Scan furtif TCP SYN (`Nmap -sS`) | L4 (Transport) | `T1046` (Network Service Discovery) | 5 paquets / 10 s | `alert` | `drop` |
| **1000002** | Brute-force SSH (`22/TCP`) | L4 (Transport) | `T1110` (Brute Force) | 4 paquets / 10 s | `alert` | `drop` |
| **1000003** | Énumération URI sensible (`/admin`) | L7 (Application) | `T1595` (Active Scanning) | Immédiat | `alert` | `drop` |

##  Déploiement Rapide (Mode IPS Inline)

1. **Activation du routage noyau et redirection vers NFQUEUE :**
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -I FORWARD -j NFQUEUE --queue-num 0
