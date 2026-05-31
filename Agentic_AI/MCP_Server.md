
https://www.youtube.com/watch?v=aetmfPUuqms


Tool to capture traffic between Mcp client  and MCP server
 - `mcp-client-and-proxy` - https://github.com/appsecco/mcp-client-and-proxy/tree/master

further this can be routed to burp using proxychain

Good Findings and Reports

https://1-day.medium.com/how-i-discovered-a-rare-vulnerability-in-mcp-server-bug-bounty-28a0ef643902

Common MCP vulnerabilities:

1. Tool Poisoning
    - Verify if MCP is adding its own context, for example you are telling it to fetch first 10 rows, but it is adding its own context and making request to drop the table itself. this can be veified by using burp

2. Confused AI
    - Ensure Tool Confusion is not happing (basically MCP provides multipl tool options for us to call, so it should not call some other tool insted of one selected by us)

3. MCP Rebinding
    - Ensure all request are going to correct server

4. Tool Shadow Attack
    - Ensure the tools list provided by MCP matched with that mentioned in documentation

5. Prompt Injection
    - Direct/Indirect Prompt Injection

6. Vulnerable Client
    - Review code for client side MCP execution for secrets , code weaknesses