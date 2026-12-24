# Partie 7 : Contre-mesures — Tableau MITRE ATT&CK

| Technique MITRE | ID | Attaque TP | Outil utilisé | Contre-mesure |
|---|---|---|---|---|
| Steal or Forge Kerberos Tickets: AS-REP Roasting | T1558.004 | AS-REP Roasting (Partie 3) | GetNPUsers.py, john | Activer la pré-authentification Kerberos pour tous les comptes. Utiliser des mots de passe longs et complexes (>25 chars). Surveiller les événements 4768 avec code 0x17. |
| Use Alternate Authentication Material: Pass the Hash | T1550.002 | Pass-the-Hash (Partie 4) | psexec.py, smbexec.py | Désactiver NTLM quand possible, forcer Kerberos. Activer Credential Guard. Limiter les comptes à privilèges (principe du moindre privilège). Surveiller les événements 4624 type 3 avec NTLM. |
| System Services: Service Execution | T1569.002 | Exécution distante via PsExec (Partie 4) | psexec.py | Restreindre les accès administratifs distants. Surveiller la création de services (événement 7045). Désactiver le partage admin (ADMIN$) sur les serveurs non-DC. Utiliser LAPS pour les mots de passe locaux. |
| Steal or Forge Kerberos Tickets: Kerberoasting | T1558.003 | Kerberoasting (Partie 5) | GetUserSPNs.py, john | Utiliser des mots de passe très longs pour les comptes de service (>25 chars, gMSA recommandé). Chiffrement AES uniquement (désactiver RC4). Surveiller les événements 4769 avec chiffrement 0x17. Réduire les SPNs inutiles. |
| OS Credential Dumping: DCSync | T1003.006 | DCSync (Partie 6) | secretsdump.py | Limiter strictement les droits "Replicating Directory Changes". Surveiller les événements 4662 avec GUID de réplication. Auditer régulièrement les ACLs du domaine. Utiliser un tier model (Partie administrative). |
