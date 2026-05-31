### [HOST DISCOVERY](#)

**Host Discovery by arp-scan**

- Scan all valid IP addresses on your local networks.
    - `arp-scan -l` / `arp-scan --localnet`
    - `arp-scan -l -I <network interface>` / `arp-scan --localnet --interface=<network interface>`
        - `arp-scan -l -I eth0`
- Scan specific subnet / IP range
    - `arp-scan <subnet>`

**Host Discovery by Netdiscover** 
- `sudo netdiscover -r 192.168.204.0/24` 

**Host Discovery by NMAP**

- No Port scan (Ping Sweep, -sn/sP) 
        - -sn can be combined with -p* options

    - When Privileged user uses for local network - ARP request are used
            - `sudo nmap -PR -sn TARGETS` (-PR indicates that you only want an ARP scan)

    - When Privileged user uses for outside local network - {ICMP echo requests, ICMP timestamp requests, TCP SYN (Synchronize) to port 443, TCP ACK (Acknowledge) to port 80 } are used
        - by ARP Scan
            - `sudo nmap -PR -sn TARGETS` (-PR indicates that you only want an ARP scan)
        - by ICMP echo Scan
            - `sudo nmap -PE -sn 10.10.68.220/24` (To use ICMP echo request to discover live hosts, add the option -PE)
        - by ICMP Timestamp 
            - `sudo nmap -PP -sn 10.10.68.220/24`
        - by ICMP Address mask scan
            -  `sudo nmap -PM -sn 10.10.68.220/24`
        - by TCP SYN Scan (SYN ->, <- SYN/ACK, -> RST)
            - `sudo nmap -PS -sn 10.10.68.220/24`
        - by TCP ACK scan (ACK -> and ACK ->, <- RST)
            -  `sudo nmap 192.168.29.0/24 -sn -n -PA`

    - When Unprivileged user uses - 3 way handhsake happens by sending SYN packets
        
        - by TCP SYN Scan (SYN ->, <- SYN/ACK, -> ACK)
            - `nmap -sn 10.10.68.220/24`
            - `nmap -sn 208.109.192.1-255`
            - `nmap -sn 208.109.192.*`
            - `nmap -sP 208.109.*.*`
            - `nmap -sn 208.109.193.* --exclude 208.109.193.5` 
            - `nmap -sn 192.168.46.0/24`



# Scan

### Autorecon

https://www.hackingarticles.in/comprehensive-guide-to-autorecon/

```
autorecon --only-scans-dir -v 192.168.29.161
```

### Nmap
- scan all ports
- scan both udp and tcp
- rescan if you stuck (if lab env is unstable)

Create a nmap dir first - mkdir nmap

All Port Scan
```
sudo nmap -p- --min-rate 10000 -A -T5 -sC -sV -oA nmap/scan 10.10.11.110
```


**Actions Required**

1. Add any hostname found in scan to  /etc/hosts file
    - you will get diffrent results for many things

2. Check if any software version found is already vulnerable and if exploit exist for it

3. Check if OS is Windows or Linux
    - Ping IP,  if TTL is 128 then its windows probaly
    - Ping IP, if TTL is 64 then its linux mostly
