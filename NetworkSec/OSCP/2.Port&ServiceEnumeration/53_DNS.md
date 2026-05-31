### DNS Enumeration
```
#host
host www.megacorpone.com
host -t mx megacorpone.com
host -t txt megacorpone.com

# nslookup
nslookup amazon.in
nslookup -type=MX amazon.in

# dig
dig amazon.in
dig mx amazon.in
dig +short mx dtcc.com

# dnsrecon
dnsrecon -d amazon.in

# dnsenum (will enumerate every possible thing)
dnsenum amazon.in
```

### DNS Zone Transfer attack
```
root@kali# dig axfr @10.10.10.175 sauna.htb
; <<>> DiG 9.11.5-P4-5.1+b1-Debian <<>> axfr @10.10.10.175 sauna.htb
; (1 server found)
;; global options: +cmd
; Transfer failed.

root@kali# dig axfr @10.10.10.175 egotistical-bank.local
; <<>> DiG 9.11.5-P4-5.1+b1-Debian <<>> axfr @10.10.10.175 egotistical-bank.local
; (1 server found)
;; global options: +cmd
; Transfer failed.
```

```
host -l sequel.htb 10.10.11.202

```