

https://www.yeswehack.com/learn-bug-bounty/server-side-template-injection-exploitation
https://www.cobalt.io/blog/a-pentesters-guide-to-server-side-template-injection-ssti

Our research attempted to craft a payload to achieve our goal on the following template engines:

Jinja2 (Python)
Mako (Python)
Twig (PHP)
Smarty (PHP)
Blade (PHP)
Groovy (Java)
FreeMarker (Java)
Razor (.NET)


# How To Identify the Vulnerability? - use a Polyglot payload composed of special characters

```
${{<%[%'"}}%\.
```
remove one char at a time to observe the diffrence in response