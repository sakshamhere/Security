# Questions

Q: You have port 22 now, tell me what all things you will check?

# SSH

# DNS (Port 53)
```
1. DNS Rebinding
2. DNS Cache Poisioning / DNS Spoofing
3. DNS Tunneling
```

#### DNS Rebinding
Attacker owns DNS server, he configures the domain TTL for a very short duration, which could be used to Bypass:

- Web browsers Same Origin Policy
- reverse proxies for private IP address causing SSRF

Remediation
- Block domains with suspiciously short TTLs
- DNS pinning (browser locks IP for a domain).


#### DNS Cache Poisioning / DNS Spoofing
Attacker injects his own DNS record (with Attacker IP) in resolver's cache, This causes the resolver to return forged IP addresses for domain names, redirecting users to attacker-controlled IP Address instead of the legitimate ones.

Remediations
- DNSSEC: Domains must be DNSSEC-enabled., DNSSEC helps defend against MITM attacks like cache poisoning. DNSSEC uses public-key cryptography. Every DNS zone has a pair of keys, DNS responses are signed with these keys.
- Use Short TTLs for critical records: this reduces window for poisoning persistence.
- Root cause: DNS was designed without authentication and relies on trust → predictable IDs, open recursion, lack of validation

#### DNS Tunneling

Basically exfiltration  of data using DNS protocol. DNS tunneling is a technique that encodes data inside DNS queries and responses so that an attacker (or an administrator in a benign use-case) can send arbitrary information over the DNS protocol. Because DNS traffic is almost always allowed through firewalls and proxies, tunneling can be used to bypass network controls and create a covert bidirectional channel between a client and a server.

for example It can be exfilterated in subdomain - https://unit42.paloaltonetworks.com/dns-tunneling-how-dns-can-be-abused-by-malicious-actors/

![alt text](image.png)

Also based on the received input attacker can send desired information in TXT record in response

Given the adversary has control over the DNS server, and that certain DNS server applications or daemons are highly configurable, it’s possible to send conditional responses back to the malware on the victim systems based on requests sent from them.

For example, if the incoming query contains a certain flag – a character – as the first subdomain to the domain name, it could be read by a program running inside the DNS service on the server and provide a custom response back to the client. This could be used for the malware to work through a set of tasks automatically, and report back accordingly to the actors to receive their next task.

