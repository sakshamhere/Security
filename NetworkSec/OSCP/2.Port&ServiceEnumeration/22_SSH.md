
### Key Actions

```
- Try connecting SSH
- Check for OpenSSH version if less than 7
- Brute Force is username is availble
- use flags like -oHostKeyAlgorithms to troubleshoot if target is an older version of SSH
```

**Connect**
```
ssh [username]@[IP]

ssh –i private_key <user name>@$ip
```

**Check OpenSSH version**
>Note that only openssh versions less than 7 are vulnerable


**(Need Username) Brute Force**
```
hydra -l student -P /usr/share/wordlists/rockyou.txt 192.72.183.3 ssh
```

**Error Handling**

Occasionally you could encounter an error where the key exchange algorithm that is supported by the target is an older version of SSH that isn't in the default list of the SSH client on our attacker box.
- If this happens, we just need to add one of the older key exchange algorithms to our attacker box supported versions with the following command syntax.
```
ssh -p [port] -okexAlgorithms=+[algorithm name] [user]@[IP]
```
- `ssh 192.168.204.134 -okexAlgorithms=+diffie-hellman-group-exchange-sha1 -oHostKeyAlgorithms=+ssh-dss -c aes128-cbc`
- `ssh -i ssh-key user@192.168.204.132 -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa`

