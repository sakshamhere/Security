import os
import re

LOG_PATTERN = re.compile(
    r'\b(log|logger|LOGGER)\.(info|debug|error|warn|trace|fatal)\s*\([\s\S]*?\);',
    re.IGNORECASE
)

# SENSITIVE_PATTERN = re.compile(
#     r'\b(?:user|username|userid|user-id|login|loginid|login-id|email|mail|token|access-token|refresh-token|jwt|bearer|session|sessionid|session-id|password|passwd|pwd|secret|credential|auth|authentication|authorization|oauth|apikey|api-key|client-secret|client-id|keycloak|saml|cookie|set-cookie|account|accountid|account-id|customer|customerid|customer-id|member|memberid|member-id|employee|employeeid|employee-id|profile|identity|principal|subject|aadhaar|aadhar|pan|passport|ssn|dob|birthdate|phone|mobile|contact|address|zipcode|postalcode|tenant|tenantid|tenant-id|accessToken|refreshToken|idToken|userDetails|userInfo|principal|authorities|roles|claims|headers|requestBody|responseBody|authorization|x-auth-token|x-api-key)\b',
#     re.IGNORECASE
# )

# SENSITIVE_PATTERN = re.compile(
#     r'\b(?:user|username|userid|user-id|login|loginid|login-id|email|mail|password|passwd|pwd|secret|credential|token|accesstoken|access-token|refreshtoken|refresh-token|idtoken|id-token|jwt|bearer|session|sessionid|session-id|jsessionid|cookie|authorization|apikey|api-key|clientsecret|client-secret|saml|assertion|claims|authentication|principal|userinfo|userdetails|requestbody|responsebody|headers|authheader|account|customer|employee|tenant)\b',
#     re.IGNORECASE
# )

SENSITIVE_PATTERN = re.compile(
    r'\b(?:user|username|userid|user-id|login|loginid|login-id|principal|subject|identity|identityid|profile|userinfo|userdetails|authenticateduser|authenticated-user|password|passwd|pwd|secret|sharedsecret|shared-secret|clientsecret|client-secret|credential|credentials|privatekey|private-key|keystore|truststore|token|accesstoken|access-token|refreshtoken|refresh-token|idtoken|id-token|jwt|bearer|session|sessionid|session-id|jsessionid|ltpa|ltpatoken|cookie|set-cookie|oauth|oidc|openid|openidconnect|authorization|authorizationcode|authcode|auth-code|saml|assertion|relaystate|artifact|ping|pingfederate|pingaccess|pingone|claims|claim|apikey|api-key|clientid|client-id|consumerkey|consumer-key|consumersecret|consumer-secret|email|mail|firstname|first-name|lastname|last-name|fullname|full-name|middlename|mobile|phone|contact|address|zipcode|postalcode|dob|birthdate|gender|account|accountid|account-id|customer|customerid|customer-id|member|memberid|member-id|employee|employeeid|employee-id|manager|managerid|manager-id|tenant|tenantid|tenant-id|iban|swift|routingnumber|routing-number|creditcard|cardnumber|card-number|cvv|request|response|requestbody|request-body|responsebody|response-body|headers|header|authorizationheader|authheader|queryparam|query-param|requestparameter|request-param|authentication|securitycontext|security-context|grantedauthority|authority|authorities|role|roles|jwtclaims|jwt-claims|issuer|audience|scope|scopes)\b',
    re.IGNORECASE
)

def find_sensitive_logs(java_file):
    try:
        with open(java_file, 'r', encoding='utf-8') as f:
            content = f.read()

        for match in LOG_PATTERN.finditer(content):
            log_statement = match.group(0)

            if SENSITIVE_PATTERN.search(log_statement):
                yield {
                    "file": java_file,
                    "statement": log_statement.strip()
                }

    except Exception as e:
        print(f"Error reading {java_file}: {e}")


def scan_project(project_root):
    for root, _, files in os.walk(project_root):
        for file in files:
            if file.endswith(".java"):
                yield from find_sensitive_logs(
                    os.path.join(root, file)
                )


if __name__ == "__main__":
    project_path = r"C:\MySpringProject"

    for result in scan_project(project_path):
        print("=" * 120)
        print(f"FILE: {result['file']}")
        print(result['statement'])