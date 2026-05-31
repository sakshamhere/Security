
## Recon & Endpoint Discovery

```
1. Check for the API documentation endpoint

```

#### API documentation endpoint

Look for endpoints that may refer to API documentation, for example:

/api
/swagger/index.html
/openapi.json

Investigate the base path. For example, if you identify the resource endpoint /api/swagger/v1/users/123, then you should investigate the following paths:

/api/swagger/v1
/api/swagger
/api

#### JS files (JS Link Finder - extension)

Also look out for JavaScript files. These can contain references to API endpoints that you haven't triggered directly via the web browser. Burp Scanner automatically extracts some endpoints during crawls, but for a more heavyweight extraction, use the JS Link Finder BApp. You can also manually review JavaScript files in Burp.

#### Bruteforce Endpoints (intruder)

https://github.com/sakshamhere/SecLists/tree/master/Discovery/Web-Content/api


#### Unused Endpoints by Verb Tampering

An API endpoint may support different HTTP methods. It's therefore important to test all potential methods when you're investigating API endpoints. This may enable you to identify additional endpoint functionality, opening up more attack surface.

For example, the endpoint /api/tasks may support the following methods:

GET /api/tasks - Retrieves a list of tasks.
POST /api/tasks - Creates a new task.
DELETE /api/tasks/1 - Deletes a task

https://portswigger.net/web-security/api-testing/lab-exploiting-unused-api-endpoint


#### Content-Type Header Tampering (Content Type Converter - extension)

Changing the content type may enable you to:

- Trigger errors that disclose useful information.
- Bypass flawed defenses.
- Take advantage of differences in processing logic. For example, an API may be secure when handling JSON data but susceptible to injection attacks when dealing with XML.

You can use the Content type converter BApp to automatically convert data submitted within requests between XML and JSON.

https://portswigger.net/bappstore/db57ecbe2cb7446292a94aa6181c9278

This extension converts data submitted within requests between various common formats:

JSON To XML
XML to JSON
Body parameters to JSON
Body parameters to XML

#### Hidden Parameters

Check for undocumented parameters that the API supports, we attempt to use these to change the application's behavior.

1. Brup Intruder : using a wordlist of common parameter names to replace existing parameters or add new parameters,  include names that are relevant to the application, based on your initial recon.

