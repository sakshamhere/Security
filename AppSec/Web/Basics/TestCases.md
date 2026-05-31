
# Login, Forgot/Reeset Password, 2FA

## Credentials - Recon
```
BASELINE TESTCASES

1. Hardcoded credentials (code, repo, metadata files, Js files etc)
```

## Register / Signup
```
BASELINE TESTCASES

1. Weak Password Poilcy
2. Password Storage (plaintext password storage, weak hashing (MD5, SHA1), predictable salts.)
3. Missing rate limit in register/signup
4. Duplicate account creation (2 signup with same email/username)
5. Duplicate account creation race condition (concurrent signups with same email/username)
6. Case-Insensitive Duplicates (Overwrite existing account password - by creating another accouount with same email/username in CAPS)
5. SignUp without email verification (leads to account takeovrers)
6. email accepts special characters like %0d%0a, %00 /n etc - (leads to bypass authentication)
7. Injection (JS, SQL/NoSQL, HTML, Command, Code, Xpath, LDAP, Large size input, null bytes, CLRF etc)
8. Improper input validation via Blacklist (email domains, injections etc)
9. Auto-Login After Registration (can lead to session fixation)
10. CSRF on Registration
11. Attacker sign up, enable MFA and lockout victim
```
```
REPORTS and WRITEUPS

Overwrite existing accounnt - by creating another accouount with same email in CAPS: https://hackerone.com/reports/187714 

email accepts special characters like %0d%0a, /n - (leads to bypass authentication)
    - https://hackerone.com/reports/815085
    - https://hackerone.com/reports/2101076
    - https://hackerone.com/reports/13679   

Attacker sign up, enable MFA and lockout victim: https://hackerone.com/reports/649533

```
- Password Storage: passowrd shouild be hashed with strong algorithm (bcrypt/Argon2/scrypt) and should be salted properly

- Overwrite existing accounnt - by creating another accouount with same email in CAPS: 
    1) Create first account via Vine for android with the mail firstaccountmail@gmail.com with the password Bla123
    2) You can now see that you can login to the account created above.
    3) Go and create another account - this time with a different password and with the mail Firstaccountmail@gmail.com - notice the CAPS (you can put the caps everywhere on the mail).
    4) Finish the creation process - and see that it succeeds
    5) Now go back and try to login with firstaccountmail@gmail.com and the password Bla123 and see that you can't. However, it's possible to login with firstaccountmail@gmail.com and the second password you have created - but you"ll login to the second created account.

- Auto-Login After Registration (can lead to session fixation): auto-login after registration can lead to a session fixation vulnerability if the application does not generate a new session ID after the user successfully registers and is logged in. An attacker visits the registration page and obtains a valid, unauthenticated session ID, The attacker then tricks the victim into using this specific, known session ID to register and auto-login,  The victim clicks the link, uses the pre-set session ID, completes the registration, and is automatically logged in, Since the attacker knows the session ID, they can now use it to impersonate the victim and gain full access.

## Email Verification

```
BASELINE TESTCASES

1. User Enumeration via resend email
2. Bypassing Email Verificationby giving wrong verification code and changing parameter "status" from False to True
3. Replay Email Verification: Email verification dosent expire even after use and directly authenticates user without password
4. Verification Token Enumeration
5. Resend verification rate limiting
6. Confirmation links & token scoping (Verify tokens limited to activation and cannot be used for other actions.)
7. Tabnabbing in Verification Email

```
```
REPORTS and WRITEUPS

1. User Enumeration via resen email: https://hackerone.com/reports/209008
2. Bypassing by giving wrong verification code and changing parameter "status" from False to True: https://hackerone.com/reports/1406471
```

- User Enumeration via resen email: 
    - Sign Up using any email address.
    - Attach a local intercepting proxy.
    - After signing up, a resend email button will appear.
    - Click on it and intercept the request.
    - For the parameter, 'email' in the request body, put your payloads i.e. email addresses to need to be enumerated.
    - Send the request.
    - Observe the response. It is verbose and states clearly if the user exists or not.

- Tabnabbing in Verification Email: Tabnabbing in a verification email is a phishing technique where an attacker sends an email with a link that, when clicked, opens a new, malicious web page in a separate tab while the original tab (perhaps the email client, or a legitimate site that opened the link) is silently redirected to a fake, cloned version of a trusted website. The goal is to trick users into entering sensitive information, such as login credentials, when they return to the original, now-phished tab. 

## Login / Signin

```
BASELINE TESCASES

1. Default Credentials used (Admin/admin, test/test etc)
2. Username Enumeration & Guessable Accounts
3. Bypassing Authentication - (empty parameters / missing parameters / null bytes)
4. Bypassing Authentication - (parameter tampering)
5. Bypassing Authentication - (Changing content-type)
6. Error Messages - Sensitive/backend infomation
7. Autocomplete Enabled (credential caching)
8. Rate Limiting - Account Lockout no present
9. Account Lockout present in web but missing in mobile sign-in
10. Username Password BruteForcing
11. Password Spraying
13. Missing CSRF Token (this can lead session fixation attack)
14. Client Side LocalStorage (credentials, PII stored on client.)
15. Referrer leakage (login credentials leaked via redirect)
16. Caching Login forms/Credentials (missing/misconfigured cache-control header)
17. Injection (JS, SQL/NoSQL, HTML, Command, Code, Xpath, LDAP, Large size input, null bytes, CLRF etc)

```
```
REPORTS & WRITEUPS

- SQL Injection: https://hackerone.com/reports/982202

- Bypassing Authentication - (parameter tampering): https://hackerone.com/reports/1709881
```


- Missing CSRF Token (this can lead session fixation attack): 
    - The attacker creates an account on a legitimate website and then crafts a malicious page that, using CSRF, forces the victim's browser to submit a login request with the attacker's credentials. 
    - The victim's browser receives a session cookie and is now logged into the attacker's account, without the victim necessarily realizing it. The victim thinks they are using their own account. 
    - The victim might use the site as normal, entering private information like search history, personal details, or even credit card information, which is then stored in the attacker's account.
    - The attacker can later log into their own account (using their own credentials) and view all the private information and activity history the victim generated. 




## MFA / 2FA

```
1. 2FA bypassed by deleting a cookie
2. 2FA bypassed by manipulating request parameters
3. 2FA Bypass by Sending Blank Code / null or 000000
4. 2FA Not Enforeced when Login is processed by SSO protocol
5. 2FA bypassed by password reset endpoint
6. 2FA bypassed post temprory account lockout
7. 2FA Code leakage in response
8. 2FA Code Reusability
9. Missing 2FA code integrity
10. CSRF on 2FA disabling
12. Enabling 2FA doesn’t expire previously active sessions

```
- 2FA bypassed by deleting a cookie
    - If 2FA depends on a cookie then, you Login with correct username and password, then Right click and open inspect element and go to application tab, Select Cookie form the left panel, Delete that specific cookie and now when you refresh page, you are not prmpted for 2FA, and you bypassed it successfully.
- 2FA bypassed by manipulating request parameters
    - when you press the button "sign in securely" intercept the request POST auth.grammarly.com/v3/api/login and in the POST message change the fields:"mode":"sms" by "mode":"email" and "secureLogin":true by "secureLogin":false, Send the modification and check, you are in your account! It was not necessary to enter the phone code.
- 2FA Bypass by Sending Blank Code
    - An attacker could bypass 2FA by sending a blank code during the authentication process.
- 2FA Not Enforeced when Login is processed by SSO protocol
    - The vulnerability arises because the login handler does not enforce TOTP verification if it detects that the login request is being processed via CAS. CAS is a single sign-on protocol that allows users to authenticate once and gain access to multiple applications. In this case, the server's failure to properly validate the authentication context when CAS is used creates a security loophole. 
    - The attacker gains access to the login page of the application. The attacker manipulates the login request to route through CAS, bypassing the normal 2FA process. The server, detecting the CAS login, skips the TOTP verification step. The attacker gains access to the account without needing the TOTP code.
- 2FA Bypassed by password reset endpoint
    - Typically, SMS-based 2FA sends a unique one-time code to the user’s registered phone number, adding an additional layer of security. However, in this instance, the password reset flow allows access to the user account without requiring the SMS code verification.
- 2FA bypassed post temprory account lockout
    - A vulnerability was identified that allowed users to bypass Two-Factor Authentication (2FA) after a temporary account lockout. This issue occurred due to a misconfiguration in how the 2FA verification process was handled post-lockout.

`2FA bypassed by deleting a cookie` : https://hackerone.com/reports/2315420

`2FA bypassed by manipulating request parameters` : https://hackerone.com/reports/665722

`2FA Bypass by Sending Blank Code` : https://hackerone.com/reports/897385

`2FA Not Enforeced when Login is processed by SSO protocol` :https://hackerone.com/reports/1448268

`2FA Bypassed by password reset endpoint`,`2FA bypassed post temprory account lockout`: https://whitehatkeepers.com/all-about-multi-factor-authentication-a131d6c20bf5



## Resend Email/SMS
```
1. No Rate limit on resend email/SMS
```
OTP Bruteforced due to lack of rate limit on resend SMS: `https://hackerone.com/reports/205000`
    - Method: we have only 3 code attempts, and we can reset the code every 30 seconds without rate limiting.
    This gave us 6 attempts in the minute, 360 attempts in the hour, and 8640 attempts in 24 hour. Since codes range has only 9999 values (it is 4-digit), we will likely succeed with the correct code in the 24-72 hours

## Email
```
1. Invalid Email Leading User Enumeration
2. Accepting two emails via parameter pollution
3. Accepting two email by manipulating JSON
4. Race Condition on email Leading same OTP
5. Acknowledging User Provided Email when Authnticated 
6. SQL Injection in email
```
- Invalid Email Leading User Enumeration:
    - Dont give success or failure response, instead give generic response like "If the email exists, OTP has been sent", to prevent user enumeration
- Accepting two emails via parameter pollution:
    - Backend may binds multiple email params into a list or takes first/last, The server blindly processes both values, generating OTPs for both attacker and victim. backend should not process multiple email parameters. Best is not take email at all in request.
- Accepting two email by manipulating JSON
    - Enter the victim's email and intercept the submit request via Burp Suite .Then right-click on the HTTP Editor inside Burp Suite and select Extensions -> Content-Type Converter -> Convert to JSON (make sure to have the Content-Type Converter plugin installed from the BApp Store)
- Race Condition: Take request on two repeater tabs, in one of them change email to attacker and in one genuine, now send them as group. you observe both of them recieve same OTP
- Acknowledging User Provided Email when Authnticated:
    - If user is authenticated and is generating OTP, the request requires valid session token, now if somehow attackr knows this session token or is able to forge user to send request for his email, then he will get the OTP since backend didnt validated email. Backend should always generate OTP for email of user who is authenticated irrespective of email given in request.
- SQL Injection in email:
    - There can be SQL Injection in email feild (e.g., '; DROP TABLE users;--@example.com)

`Race Condition on email Leading same OTP` : https://hackerone.com/reports/3020733
    - Email Update functionality is vulnerable to Race Condition, giving same OTP for 2 request

`Accepting two email by manipulating JSON` : https://hackerone.com/reports/2293343

## Redirect

1. Check for open redirect or injection via email field (e.g., email=test@example.com&redirect=http://evil.com)

## OTP
```
1. OTP Expiration
2. OTP Randomness
3. OTP Reuse / Replay
4. OTP Bruteforce
5. OTP Bruteforce with IP roation
6. OTP Not Bound To User Identity
7. OTP Submission without CSRF-token
8. OTP Generation with no rate-limit
9. Response Manipulation Leading to OTP Bypass
```


- OTP should expire in specfied time
- OTP should be unpredictable and random
- OTP should not be allowed to reuse, Mark OTP as "used" after successful validation to prevent replay.
- OTP should not be allowed to bruteforce, either set rate limit or add captcha to it with proper captcha verfication
- OTP should be valid only for user who requested: Attacker can generate an OTP and apply it to another user’s account (victim’s account).
- OTP Submission without CSRF token: An attacker can trick a user’s browser (where the user is authenticated) to submit an OTP request to the application without the user’s intent, possibly completing a sensitive action like account takeover or linking a new device.
- Response Manipulation Leading to OTP Bypass, for example if you request for verification code, you provide wrong code, you intercept response and change a parameter "status:false" to "status:true". By doing so you were able to bypass verification.


`OTP Not Bound To User Identity`: https://hackerone.com/reports/1443211

`Response Manipulation Leading to OTP Bypass`: https://hackerone.com/reports/1406471

## Forgot Password
```
1. User Enumeration Through Forgot Password Feature
```

- User Enumeration Through Forgot Password Feature
    - Forgot password provides information/hint on user existance, instead It should display like "if that mail address exists in our system, then we will send password reset link."

## Change Password

```
BASELINE TESTCASES

1. Old Password remains valid after change

```

## Password reset / reset link / reset token
```
1. Session is not invalidated after password reset
2. Password Reset Link / Reset Token Not Expiring
3. Old unused password reset link should expire if email is changed
4. Reset Cookie link page cookie is stored for hours
5. Password Reset Link Leaked in HTTP Referrer Header
6. Password Reset of victim by Manipulated JWT
7. Reset token exponsed in response itself

```
- Session is not invalidated after password reset
    - Login in your account in two browser, Change password in any one browser, Refresh the page of another browser, you will see that other session is not logged out!, Hence, there was a failure to invalidate session on password change, Impact: If attacker have user password and logged in different places, As other sessions is not destroyed, attacker will be still logged in your account even after changing password
- Old unused password reset link should expire if email is changed
    - If password reset link is generated and not used, now if user changes email from A to B and if still that link for A is valid then its an isssue
- Reset Cookie link page cookie is stored for hours
    -  If the user uses a shared computer or someone access on the user's computer can go to the Forgotten your password page and change the user password. The cookie remain for hours on the computer, decreasing cookie expiration can decrease account takeover risk.
- Password Reset Link Leaked in HTTP Referrer Header
    - It has been identified that the application is leaking referrer token to third party sites. In this case it was found that the password reset token is being leaked to third party sites which is a issue knowing the fact that it can allow any malicious users to use the token and reset the passwords of the victim.

- Password Reset of victim by Manipulated JWT:
    - Took the cookie with attakers email from password reset, this cookie included a JWT token specific to this email, took the OTP on attcker email as well. Now used victim email and captured the cookie which included JWT specific to victims email then dropped request. Now user OTP from attacks email box and replace the cookie with victims cookie and send the request, We are able to reset victims password.

- Reset token exponsed in response itself: In password reset flow, when we enter email, the reset token is sent on email provided, it was found that the token was included in the http resepons only, This meant I didn’t even need access to the victim’s email. With the token exposed directly in the response body, I could simply grab it, craft the reset URL, and reset the account password without the user ever knowing.

`Old password reset link should expire if email is changed` : https://hackerone.com/reports/8082

`Reset Cookie link page cookie is stored for hours` : https://hackerone.com/reports/1004536

`Password Reset Link Leaked in HTTP Referrer Header` : https://hackerone.com/reports/751581

`Password Reset of victim by Manipulated JWT`: https://hackerone.com/reports/2831902?utm_source

`Reset token exponsed in response itself`:  https://medusa0xf.com/posts/how-i-found-an-account-takeover-bug-in-the-forgot-password-flow/

## Captcha verification
```
1. CAPTCHA poor verfication
```

- Captcha is implemented to prevent ratelimit/bruteforce, if it itself is not validated then it like not having it

# Authentication & Authorization

## Session Cookie
```
# BASELINE TESCASES

1. Session Fixation (Session ID should change after login/logou)
1. Missing/Misconfigured Cookie Security Attributes (Secure, HttpOnly, SameSite)
3. Session Cookie Scope (Path and Domain)
2. Session Cookie Expiration Policy (Expires / Max-Age)
3. Session Timeout (Session should expire after inactivity period)
4. Cookie contains Sensitive Data without encryption
3. Session Persistence / Reuse (Server should invalidate the cookie; reuse should fail.)
4. Concurrent sessions Allowed
5. Set-Cookie header by response manipulation
5. Path-based cookie overwriting
6. Cookie disclosure in referrer headers and URLs

```
```
# REPORTS and WRITEUPS
```
- Multiple sessions Allowed: allowing multiple sessions is a significant security risk because it increases the potential for account hijacking, unauthorized access, and makes it harder to track malicious activity. If one session is compromised, all other concurrent sessions for that user are also vulnerable, and it can be difficult for a user to detect that their account has been breached.

- Set-Cookie header by response manipulation: Try to inject or overwrite cookies via response manipulation.Server should sanitize Set-Cookie headers.

- Path-based cookie overwriting: Path-based cookie overwriting occurs when a new cookie is set with the exact same name, domain, and path as an existing cookie, causing the browser to replace the old cookie's value and attributes with the new ones. when an attacker can set a cookie with a broader or overlapping path attribute than an existing, legitimate cookie on the same domain, thereby overwriting or manipulating its value. This can lead to various security issues, including session hijacking, privilege escalation, and data theft.
    - For example:  If an application sets a sensitive cookie (e.g., a session ID) with a specific path (e.g., /admin/), and an attacker can create another cookie with the same name but a broader path (e.g., /), the attacker's cookie can overwrite the legitimate one. When a browser receives multiple cookies with the same name but different paths, it prioritizes the cookie with the most specific path that matches the current request. However, if an attacker can set a cookie with a path that encompasses the legitimate cookie's path and is received after the legitimate cookie, the attacker's cookie can take precedence.

## JWT
```
1. Token expiration (Improper Validation of Expiration Claim `exp`)
2. Refresh token reuse
3. Improper Validation of user-identifying (userid) Claim `sub`
4. Weak JWT Signature Algorithm
5. Accepting arbitrary signatures
6. Accepting tokens with no signature (alg:none)
7. Algorithm Confusion: RS256 ↔ HS256 Confusion
8. Brute-forcing HMAC secret for HS256 (HMAC+SH256)
9. HMAC Secret disclosed at client side
10. Password Reset of victim by Manipulated JWT
11. Injecting self-signed JWTs via the jwk parameter / jku parameter / kid parameter
12. Token Leak in URL query string / referer header / Third-party redirects (OAuth redirect_uri with token) / Logs
13. Outdated or vulnerable JWT libraries
```
```
Tools Required: 
- BurpSuite, 
- Hashcat (bruteforce), 
- jwt_forgery.py, rsa_sign2n (Deriving public keys from existing tokens) https://github.com/silentsignal/rsa_sign2n
- https://www.jwt.io/
```

- JWT expiration (Improper Validation of Expiration Claim `exp`): Even if the JWT signature is properly verified, some implementations forget to enforce or properly check the exp claim. That means — a token that’s expired could still be accepted as valid, letting an attacker reuse old tokens. Developers verify only the signature but skip verifying whether exp is still valid.

- Refresh token reuse: use same refresh token from different clients; server should invalidate both.

- Improper Validation of user-identifying (userid) Claim `sub`: 
    - Backend service trusts the sub (user id) or any user-identifying claim inside a JWT without correctly validating it.

    - common root causes:
        - App reads user id from the HTTP request (query/body/cookie) instead of the verified token.
        - claims are not verified
        - `sub` treated as a string when it should be numeric, or not normalized, leading to ambiguous matches

- Accepting arbitrary signatures: JWT libraries typically provide one method for verifying tokens and another that just decodes them. For example, the Node.js library jsonwebtoken has verify() and decode(). Occasionally, developers confuse these two methods and only pass incoming tokens to the decode() method. This effectively means that the application doesn't verify the signature at all.


- Accepting tokens with no signature `(alg:none)`: JWTs can be signed using a range of different algorithms, but can also be left unsigned. In this case, the alg parameter is set to none, which indicates a so-called "unsecured JWT". Due to the obvious dangers of this, servers usually reject tokens with no signature. However, as this kind of filtering relies on string parsing, you can sometimes bypass these filters using classic obfuscation techniques, such as mixed capitalization and unexpected encodings. Note- `Even if the token is unsigned, the payload part must still be terminated with a trailing dot.`

- Weak JWT Signature Algo: 
    - Strong Assymetric Algoritms are recommeded -  (RS256 (RSA using SHA256), ES256 (ECDSA using P-256 and SHA256) and PS256 (RSASSA-PSS using SHA256))
    - Symmetric Algorithms (like HS256) might be acceptable: While generally less secure than asymmetric options for broader use cases, HS256 can be acceptable for small, internal applications where all services can securely share a secret key and the performance benefits of symmetric encryption are significant.

- Algorithm Confusion (alg:none): Algorithm confusion happens when the backend trusts the alg field in the JWT header instead of enforcing a fixed algorithm server-side.
    - `none` Algorithm Bypass: Some old JWT libraries would skip signature validation when alg: none is used — so the attacker becomes any user (e.g., “admin”).

- Algorithm Confusion (RS256 ↔ HS256 Confusion Attack): Symmetric Algorithm like HS256 (HMAC + SHA-256) use a "symmetric" key. This means that the server uses a single key to both sign and verify the token. Clearly, this needs to be kept secret, just like a password. Assmetric algorithm such as RS256 (RSA + SHA-256) use an "asymmetric" key pair. This consists of a private key, which the server uses to sign the token, and a  public key that can be used to verify the signature. 
    - Original secure header: { "alg": "RS256", "typ": "JWT" } -> Attacker changes it to: { "alg": "HS256", "typ": "JWT" } -> Attacker signs the payload using the public key (since RS256 public key is known) -> Server blindly verifies it.
    - Common Root Cause: many JWT library provide algorithm-agnostic method for verifying signatures, when developers assumes that they simply need to pass the public key of RS256 in it. These methods rely on the `alg` parameter in the token's header to determine the type of verification they should perform when attacker pass RSA public key by changing algo to HS256, it takes the publi key as HMAC secret and This means that an attacker could sign the token using HS256 and the public key, and the server will use the same public key to verify the signature.

- Brute-forcing secret of HS256: When implementing JWT applications, developers sometimes make mistakes like forgetting to change default or placeholder secrets. They may even copy and paste code snippets they find online, then forget to change a hardcoded secret that's provided as an example. In this case, it can be trivial for an attacker to brute-force a server's secret using a wordlist of well-known secrets [wordlist](https://github.com/wallarm/jwt-secrets/blob/master/jwt.secrets.list)
    - Brute-forcing secret keys using hashcat: You just need a valid, signed JWT from the target server and a wordlist of well-known secrets. You can then run the following command, passing in the JWT and wordlist as arguments:
    ```
    hashcat -a 0 -m 16500 <jwt> <wordlist> --show
    ```
    Hashcat signs the header and payload from the JWT using each secret in the wordlist, then compares the resulting signature with the original one from the server. If any of the signatures match, hashcat outputs the identified secret.

- HMAC Secret disclosed at client side - In rare case if JWT generation takes place at client side then secret might be hardocded and disclosed - https://hackerone.com/reports/638635?utm_source=chatgpt.com

- Password Reset of victim by Manipulated JWT: Took the cookie with attakers email from password reset, this cookie included a JWT token specific to this email, took the OTP on attcker email as well. Now used victim email and captured the cookie which included JWT specific to victims email then dropped request. Now user OTP from attacks email box and replace the cookie with victims cookie and send the request, We are able to reset victims password.

- Injecting self-signed JWTs via the jwk parameter: The JSON Web Signature (JWS) specification describes an optional `jwk (JSON Web Key)` header parameter, Ideally, servers should only use a limited whitelist of public keys to verify JWT signatures. However, misconfigured servers sometimes use any key that's embedded in the jwk parameter. You can exploit this behavior by signing a modified JWT using your own RSA private key, then embedding the matching public key in the jwk header. https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-jwk-parameter

- Injecting self-signed JWTs via the jku parameter: Instead of embedding public keys directly using the jwk header parameter, some servers let you use the jku (JWK Set URL) header parameter to reference a JWK Set containing the key. When verifying the signature, the server fetches the relevant key from this URL. More secure websites will only fetch keys from trusted domains, but you can sometimes take advantage of URL parsing discrepancies to bypass this kind of filtering. https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-jku-parameter

- Injecting self-signed JWTs via the kid parameter: Servers may use several cryptographic keys for signing different kinds of data, not just JWTs. For this reason, the header of a JWT may contain a kid (Key ID) parameter, which helps the server identify which key to use when verifying the signature. https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-kid-parameter

`Expiration claim was not verified` : https://hackerone.com/reports/1760403?utm_source

`No Algo Verification`: https://hackerone.com/reports/2472798?utm_source

`Algorithm Confusion (RS256 ↔ HS256 Confusion Attack)`: https://portswigger.net/web-security/jwt/algorithm-confusion#symmetric-vs-asymmetric-algorithms

`HMAC Secret disclosed at client side`: https://hackerone.com/reports/638635?utm_source

`Password Reset of victim by Manipulated JWT`: https://hackerone.com/reports/2831902?utm_source

## OAuth & OpenId Connect


- [OWASP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html?utm_source) 
- [Portswigger Explaination](https://portswigger.net/web-security/oauth) 
- [Porswigger Blog - Hidden OAuth Vectors](https://portswigger.net/research/hidden-oauth-attack-vectors)

```
BASELINE TESTCASES

1. Improper implementation of the implicit grant type (Impersonating other user by Manipulating parameters)
2. Manipulate grant type - may bypass auth flow (for ex change grant_type from "password" to "client_credentials")
2. Manipulate auth_type or similar parameter in request
2. Improper CSRF "State" paramaeter ("nonce" in openId) implementation
3. SSRF using "redirect_uri"
4. Path Traversal using "redirect_uri" / "callback_url"
5. Open redirect using "redirect_uri" / "callback_url"
6. OAuth `redirect_uri` / "callback_url" bypass using IDN homograph attack
7. `redirect_uri`/ "callback_url" open redirect works when provided invalid scope
7. AccountTakeover by bypassing email verification of email-password login using OAuth
8. AccountTakeover by bypassing email verification by replacing cookies using OAuth
9. client_secret stored in plain text in the database
10. Access_token lead in referer header
11. OAuth2 "authorization_code" is valid indefinetly
12. Reflected xss in redirect_uri
13. Unverified Scope Upgrade in Authorization code grant type (assuming he registered his own client application)
14. Unverified Scope Upgrade in Implicit grant type (assuming he stole access token)
15. (OpenID) Unprotected dynamic client registration Leading SSRF (logo_uri, jwks_uri, sector_identifier_uri, request_uri)
16. (OpenID) `request_uri` based authorization requests leading SSRF
17. Check "/.well-known/webfinger" (it may allow to validate user)
```
```
REPORTS / WRITEUPS
```
0. Manipulate grant type - may bypass auth flow: https://medium.com/@bugbounty0901/oauth-authentication-bypass-leading-to-pii-disclosure-5d243b62d532
1. Manipulate auth_type: https://medium.com/infosec/how-i-was-able-to-uniquely-bypass-authentication-while-web-pentesting-cd5d8d6a2837
1. Stealing Token via Open Rediect in redirect_uri:
    - https://hackerone.com/reports/665651
    - https://hackerone.com/reports/131202 
    - https://hackerone.com/reports/7900
2. Stealing Token via Path travsersal in redirect URI`: https://hackerone.com/reports/1861974
3. OAuth `redirect_uri` bypass using IDN homograph attack`: https://hackerone.com/reports/861940
4. redirect_uri` open redirect works when provided invalid scope`: https://hackerone.com/reports/55525
5. AccountTakeover by bypassing email verification of email-password login using OAuth`: https://hackerone.com/reports/1074047
6. AccountTakeover by bypassing email verification by replacing cookies using OAuth`: https://hackerone.com/reports/922456
7. client_secret stored in plain text in the database`: https://hackerone.com/reports/1994324
8. access_token lead in referer header`: https://hackerone.com/reports/166942
9. `OAuth2 "authorization_code" is valid indefinetly`: https://hackerone.com/reports/1784162
10. `Reflected xss in redirect_uri`: https://hackerone.com/reports/1502099
```
BREIF DESCRIPTION
```
- OAuth `redirect_uri` bypass using IDN homograph attack: IDN homography attack exploits the fact that many different characters look alike such as semrush.com is different from sеmrush.com because in the latter we used the Cyrillic letter е which looks exactly like the latin e. Similarly, all domain names like sémrush.com, sêmrush.com, sèmrûsh.com, šemrush.com, etc. will be treated as valid since the backend is somehow not idempotent since it will be fooled to map those to semrush.com. - https://hackerone.com/reports/861940

- AccountTakeover by bypassing email verification of email-password login using OAuth: In this case the app supports two ways of Authentication and account creation, one is email-password login which requires email verification, second is OAuth using google etc. Attacker enters victims email and password of his choice in email-pass login, he gets stuck as email verification is needed. Now the victim uses OAuth using google with victims email to create account on app, due to which the verification which attacker required get bypassed, because the app dosent verify that same email verification was pending using email-pass login. So now attacker can use victims email and password which he gave and take over account.

- AccountTakeover by bypassing email verification by replacing cookies: 1. Create a Bitbucket or GitHub account with a random email, and login to https://laravelshift.com/. (We're seeding a victim account). 2. In a different browser, create a new GitLab account with that same email but never confirm it. 3. In that browser, visit LaravelShift and click "Sign in with GitLab", notice you land on a page that states you cannot complete the OAuth grant without validating your email. 4. Run the following request in Burp replacing your cookies, CSRF token, and state parameter. 5. Notice the request succeeds with a 302 to LaravelShift with the code. 6. Visit that URL and notice you get logged into the victim's account from, This works since the GitLab email is assumed to be trusted and validated.

- Unverified Scope Upgrade in Authorization code grant type (assuming he registered his own client application): For example, let's say the attacker was able to register his own client application, now attacker's malicious client application initially requested access to the user's email address using the openid email scope. After the user approves this request, the malicious client application receives an authorization code. As the attacker controls their client application, they can add another scope parameter to the code/token exchange request containing the additional profile scope, If the server does not validate this against the scope from the initial authorization request, it will sometimes generate an access token using the new scope and send this to the attacker's client application

- Unverified Scope Upgrade in Implicit grant type (assuming he stole access token): For the implicit grant type, the access token is sent via the browser, which means an attacker can steal tokens associated with innocent client applications and use them directly. For example, lets say attacker has already stolen an access token, now they can send a normal browser-based request to the OAuth service's /userinfo endpoint, manually adding a new scope parameter in the process.

- Improper implementation of the implicit grant type (Impersonating other user by Manipulating parameters): In this flow, the access token is sent from the OAuth service to the client application via the user's browser as a URL fragment. The client application then accesses the token using JavaScript. The trouble is, if the application wants to maintain the session after the user closes the page, it needs to store the current user data (normally a user ID and the access token) somewhere. To solve this problem, the client application will often submit this data to the server in a POST request and then assign the user a session cookie, effectively logging them in. However, in this scenario, the server does not have any secrets or passwords to compare with the submitted data, which means that it is implicitly trusted. In the implicit flow, this POST request is exposed to attackers via their browser. As a result, this behavior can lead to a serious vulnerability if the client application doesn't properly check that the access token matches the other data in the request. In this case, an attacker can simply change the parameters sent to the server to impersonate any user. [example](https://portswigger.net/web-security/oauth/lab-oauth-authentication-bypass-via-oauth-implicit-flow)


- (OpenID) Unprotected dynamic client registration Leading SSRF:  The OpenID specification outlines a standardized way of allowing client applications to register with the OpenID provider. If dynamic client registration is supported, the client application can register itself by sending a POST request to a dedicated `/registration` endpoint. The OpenID provider should require the client application (Admin user mostly) to authenticate itself. However, some providers will allow dynamic client registration without any authentication or with low privileged user session, which enables an attacker to register their own malicious client application. This can have various consequences depending on how the values of these attacker-controllable properties are used. 
For example - let's say from the OpenID specification (`/.well-known/openid-configuration`) we found that the client applications can provide a URL for their logo for their app using the `logo_uri` property during dynamic registration. We can add the cllaborater URL to this and check for SSRF, later once confirmed we can exfiltreate data from internal network (for ex AWS metadata etc) [example](https://portswigger.net/web-security/oauth/openid/lab-oauth-ssrf-via-openid-dynamic-client-registration) [More Detail](https://portswigger.net/research/hidden-oauth-attack-vectors)


- (OpenID) request_uri based authorization requests leading SSRF: Nomrally the initial Authorization request includes details in request parameters (For ex: GET /authorize?response_type=code&client_id=abc&redirect_uri=https://client/cb&scope=openid-email&state=xyz), However Some OIDC/OpenID providers let the client send the whole authorization request as a single JWT by passing a request_uri that points to that JWT. request_uri is something which service provider needs to fetch.
Now for example- if Attacker controls this request_uri (client-supplied), an attacker can point it at an internal endpoint and When the provider fetches that URI, it will make a request from inside your network leading to SSRF.

- Check "/.well-known/webfinger" (it may allow to validate user): The "/.well-known/webfinger" is a standard OpenID endpoint that displays information about users and resources used on the server. For example, it can be used in the following way to validate that the user "anonymous" has an account on the server. This is just another OpenID endpoint that you probably won't find during crawling, as it's meant to be used by the OpenID client applications and these requests are not sent from the browser side. - https://portswigger.net/research/hidden-oauth-attack-vectors




## SAML

- [OWASP Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html#introduction)
- [Refrerence](https://medium.com/@ibm_ptc_security/saml-security-fundamentals-and-penetration-testing-892145dde398)
- [Best- Ref-part1](https://epi052.gitlab.io/notes-to-self/blog/2019-03-07-how-to-test-saml-a-methodology/)
- [Part2](https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/)
- [Part3-and-Additional-Writeups]https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/
```
BASELINE TESCASES

1. XML Signature Wrapping (XSW) Attack
2. XML Signature Exclusion Attack (Unsigned SAML response accepted)
3. XML External Entity (XXE) via SAML
4. Extensible Stylesheet Language Transformation (XSLT) via SAML
5. Certificate Faking (SAML signed with Attacker keys accepted)( whether or not the SP verifies that the Assertion came from a trusted IdP )
6. Token Recipient Confusion (SAML-TRC)
7. SAML Replay Attack (message expiration)
8. Open Redirect (RelayState parameter)

```
Tools: BurpSuite, SAML Raider - Burp Suite extension , [SAML Dev Tool](https://www.samltool.com/encode.php)
Payloads: 
[XSLT Payloads](https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#extensible-stylesheet-language-tranformation-payloads)
```
REPORTS / WRITEUPS
```
1. XML Signature Wrapping (XSW) Attack`:
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#xml-signature-wrapping
- https://medium.com/@ibm_ptc_security/saml-security-fundamentals-and-penetration-testing-892145dde398
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#xml-signature-wrapping-write-ups

2. XML Signature Exclusion Attack (Unsigned SAML response accepted)`:
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#xml-signature-exclusion
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#xml-signature-exclusion-write-ups

3. XML External Entity (XXE) via SAML`:
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#xml-external-entity-via-saml
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#xml-external-entity-via-saml-write-ups

4. Extensible Stylesheet Language Transformation (XSLT) via SAML`:
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#extensible-stylesheet-language-transformation-via-saml
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#extensible-stylesheet-language-transformation-via-saml-write-ups

5. Certificate Faking`: 
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#certificate-faking
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#certificate-faking-write-ups

6. Token Recipient Confusion`: 
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#token-recipient-confusion
- https://epi052.gitlab.io/notes-to-self/blog/2019-03-16-how-to-test-saml-a-methodology-part-three/#token-recipient-confusion-write-ups

```
BRIEF DESCRIPTION
```

- Signature Exclusion attack (Unsigned SAML response accepted): A Signature Exclusion attack targets SAML implementations that improperly handle responses lacking a digital signature. In this attack, the SAML response is modified to remove the `ds:Signature` element entirely. If the service provider (SP) is misconfigured to verify a signature only when one is present, and defaults to accepting unsigned responses, this behaviour introduces a serious security flaw. By exploiting this misconfiguration, an attacker can manipulate the contents of the SAML response — such as replacing the authenticated user’s identity with that of another user (e.g., an admin) — and submit the unsigned response to the SP. Since there is no signature to validate and the SP does not explicitly enforce signature verification as mandatory, the manipulated assertion is accepted as legitimate. This effectively allows the attacker to impersonate arbitrary users, bypassing authentication controls altogether.

- XML Signature Wrapping (XSW): https://epi052.gitlab.io/notes-to-self/blog/2019-03-13-how-to-test-saml-a-methodology-part-two/#xml-signature-wrapping
XML Signature Wrapping (XSW) is a security vulnerability that tricks systems into processing malicious, unsigned data in an XML document, even while a valid digital signature for the original document is also present. The attack exploits a mismatch between the signature validation process and the application's business logic
The attacker leverages this by wrapping a malicious assertion around or alongside the signed one, knowing that the signature verification process will only verify the legitimate assertion, while the application might incorrectly process the attacker’s injected data.

- SAML Replay Attack: A replay attack involves the interception and malicious reuse of legitimate SAML messages by an attacker to impersonate a user and gain unauthorized access. This threat arises when systems lack proper safeguards to detect and block reused assertions — such as enforcing strict time-based validity windows or implementing single-use tokens tied to each session. Typically, a SAML assertion remains valid for a short duration (often around one minute), allowing sufficient time for it to be issued by the identity provider and consumed by the service provider. The permitted timeframe is defined within the <saml:Conditions> element, using the NotBefore and NotOnOrAfter attributes to set the valid window for the assertion. Validate that the SAML assertion is rejected if it is used outside the validity window defined by the NotBefore and NotOnOrAfter attributes in the <saml:Conditions> tag.

- Open Redirect (RelayState parameter): The RelayState parameter sent along with the SAML Request is state information sent by the SP to the IdP so that the SP knows who initially asked for the resource when the SAML Response comes back. The SAML Response must contain the same RelayState value. This mechanism ensures that essential context and data are not lost during the asynchronous process. However, this RelayState parameter can be abused by an attacker to conduct open redirect attacks.

- XML External Entity (XXE) via SAML: If the SP server uses a custom XML parser or one that is vulnerable to XXE, it is possible to inject a payload into the SAML assertion in order to exploit an XML External Entity when parsing the SAML assertion.

- Extensible Stylesheet Language Transformation (XSLT) via SAML: Extensible Stylesheet Language Transformation (XSLT) is a Turing-complete language for transforming XML documents into other document types such as HTML, JSON, or PDF. An important aspect to note here is that the attack doesn’t require a valid signature to succeed. The reason for this is that the XSLT transformation occurs before the digital signature is processed for verification. Basically, we need a signed SAML Response to perform the attack, but the signature can be self-signed or invalid. XSLT starts out just like XXE via SAML. We intercept the SAML Response and generate a burp Collaborator URL for use in our payload. After that, we generate a payload. We’ll stick with the payload outlined above.

- Certificate Faking: Certificate faking is the process of testing whether or not the Service Provider verifies that a trusted Identity Provider signed the SAML Message. The trust relationship between SP and IdP is established and should be verified each time a SAML Message is received. This allows a self-signed (ie attacker signed) certificate to sign the SAML Response or Assertion.
After signing the message with the self-signed cert, when we send it on its way. If we authenticate, we know that we can sign our SAML Messages. The ability to sign our SAML Messages means we can change values in the Assertion and they will be accepted by the Service Provider.

- Token Recipient Confusion: If the target SP is serviced by an IdP to which you have a legitimate account on a different SP serviced by the same IdP, test whether or not the target SP accepts a valid Assertion meant for the valid SP (Token Recipient Confusion). Token Recipient Confusion tests whether or not the Service Provider validates the Recipient. The Recipient field is an attribute of the SubjectConfirmationData element, which is a child of the Subject element in a SAML Response. The Recipient attribute found on the SubjectConfirmationData element is a URL that specifies the location to which the Assertion must be delivered. If the Recipient is a different Service Provider than the one who receives it, the Assertion should not be accepted.

# Bypass Authentication & Authorization

# File Upload

[Payload Ref](https://swisskyrepo.github.io/PayloadsAllTheThings/Upload%20Insecure%20Files/#defaults-extensions)
```
0. Bypass validation Uppercase/Lowercase extension (.pHp, .pHP5, .PhAr)
1. Diffrent extensions (.svg, .gif, .csv, .xml, .avi, .js, .zip, .html)
2. Double extensions (jpg.php, .png.php5 etc..)
3. Null bytes (.php%00.jpg, .php\x00.jpg)
4. Mulitple dots (file.php.....) on Windows when a file is created with dots at the end those will be removed
5. Whitespace and new line characters (.php%20, php%0d%0a.jpg, .php%0a)
6. Right to Left Override (RTLO): name.%E2%80%AEphp.jpg will became name.gpj.php
7. Slash Tricks (file.php/, file.php.\, file.j\sp, file.j/sp)
8. Multiple Special Characters (file.jsp/./././.) Some validators reject (file.jsp) but allow (file.jsp/./.) And OS may normalize it to (file.jsp)
9. UTF-8 Filename Injection

Manipulate content-type header
2. Stored XSS 
3. RCE via File Upload with Null Byte
```
```
Reoprts and WriteUps
```
`RCE via File Upload with Null Byte`:  https://hackerone.com/reports/2054184

```
BRIEF DESCRIPTION

Slash Tricks - Filename validation sees file.php/ (safe), Server drops trailing slash → file.php (dangerous).

Different systems treat slashes differently:

- Linux: / path separator
- Windows: \ path separator
- Web servers normalize paths differently


```



# Authorization Bypass

```
BASELINE TESTCASES

1. Change the Letter Case       (/admin → 403 Forbidden, /AdMiN → 200 OK , etc)
2. Alternate HTTP Versions      ( /admin with HTTP/1.1 → 403, /admin with HTTP/1.0 → 200 , etc)
3. HTTP Method Fuzzing          (GET /admin → 403, POST /admin → 403, PATCH /admin → 200)
4. Path Fuzzing                 (/admin/..;/, /./admin/, //admin//, /admin?, %2e%2e/admin (Encoded ../) , etc)
5. Response Manipulation        (for example change “success”:false to “success”:true)
6. Status code manipulation     (change 4xx response code to 200 OK)
7. Js File analysis             (might find token or code in JS file)

```




## Audio / Video / Image

## Video


## Privilege Escalation



## IDOR
```
BASELINE TESTCASES                               

```


