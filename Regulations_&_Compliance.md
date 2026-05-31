
## The RegSCI (Regulated Security Control Impact) framework by U.S. Securities and Exchange Commission (SEC).

It refers to the `impact level` of a vulnerability in terms of regulatory compliance or mandatory security controls imposed by law or industry regulations (e.g., GDPR, HIPAA, PCI-DSS).

It was issued by the SEC (Securities and Exchange Commission), especially applying to entities in the financial industry such as: Broker-dealers, Alternative Trading Systems (ATS), National Securities Exchanges

The purpose of RegSCI is to:
- Design, implement, and maintain robust technology systems.
- Prevent system disruptions and security incidents.
- Maintain the integrity, availability, and security of systems that impact financial market participants.

The SCI Systems - These are the automated systems that directly support any of the following six key securities market functions:

- Trading
- Clearance and settlement
- Order routing
- Market data
- Market regulation
- Market surveillance

In the context of RegSCI, web applications are classified into 4 categories based on their impact on regulated systems and compliance obligations.

#### Critical

The Critical SCI systems represent potential single points of failure in the U.S. securities markets.
The failure or compromise of these systems could have a significant impact on the market's stability. Therefore, they are subject to stromger requirements for capacity, integrity, resiliency, availability, and security

#### Direct

These web applications have a direct connection to regulated activities or regulated data systems

For example - A financial web app used by employees to manage trading operations or A customer-facing banking portal that handles account balances, transactions, or sensitive personally identifiable information (PII).

These must require Highest level of RegSCI controls and requires strict security measures, monitoring, and compliance reporting.

#### Indirect

These web applications don’t interact directly with regulated data or regulated financial processes but provide access to systems that do.

For example - A web admin panel that configures infrastructure components which in turn manage regulated systems.

These must be treated carefully because they can serve as an entry point to regulated data or critical systems.


#### None

Web applications that have no relation to regulated activities, regulated systems, or business-critical systems.

For example - Non-sensitive informational web app (e.g., public blog).

These have Lowest security requirement in RegSCI, Standard good security practices apply, but no special regulatory handling needed.


| **Severity Rank**   | **Classification** | ✅ Definition                                                                                                                                                                                                                                                                                                 |
| ------------------- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1️⃣ Most Severe     | 🔴 **Critical**    | Systems that are **critical to the continuity of regulated business operations**, even if they don’t directly handle regulated data. <br>👉 Example: Central system for order matching, clearing systems supporting trading operations. Failure leads to systemic risk or disruption of regulated functions. |
| 2️⃣ High Severity   | 🟠 **Direct**      | Systems that **directly process regulated data or perform regulated activities**. <br>👉 Example: Customer trading portal, account management system that handles financial transactions. Regulatory controls apply immediately if compromised.                                                              |
| 3️⃣ Medium Severity | 🟡 **Indirect**    | Systems that **support regulated functions or provide indirect access to regulated systems** but do not directly handle regulated data. <br>👉 Example: Internal support dashboard used by staff to query regulated databases. Risk exists but less immediate.                                               |
| 4️⃣ Lowest Severity | ⚪ **None**         | Systems that have **no relation to regulated systems or critical business operations**. <br>👉 Example: Public marketing website, non-sensitive internal tools (e.g., HR portal). No special regulatory controls required.                                                                                   |


## The (NYDFS) New York State Department of Financial Services

The New York State Department of Financial Services (NYDFS) is the primary regulatory authority overseeing financial services and products in New York State

NYDFS seeks to:

- Ensure the safety and soundness of financial institutions.
- Protect consumers from financial fraud and misconduct.
- Promote transparency and accountability within the financial services industry.
- Adapt to emerging financial technologies, ensuring that regulations keep pace with innovation

#### (23 NYCRR 500) Cybersecurity Regulation 

One of NYDFS's significant initiatives is the implementation of the Cybersecurity Regulation (23 NYCRR 500), which:

- Requires financial institutions to establish and maintain a cybersecurity program.
- Mandates the designation of a Chief Information Security Officer (CISO).
- Enforces the development of a cybersecurity policy and incident response plan.
- Imposes annual certifications of compliance with the regulation.


## CFTC (Commodity Futures Trading Commission)

The CFTC (Commodity Futures Trading Commission) is an independent U.S. federal agency established in 1974 under the Commodity Futures Trading Commission Act.

The CFTC’s core mission is to:

- Regulate the U.S. derivatives markets, including futures, swaps, and certain kinds of options.
- Promote the integrity, resilience, and transparency of the derivatives markets.
- Protect market participants and the public from fraud, manipulation, abusive practices, and systemic risk.

Relationship with SEC

- The SEC (Securities and Exchange Commission) oversees securities markets (stocks, bonds, options on stocks).
- The CFTC focuses on commodity futures, swaps, and derivatives markets.

They coordinate in areas where the lines blur (e.g., security-based swaps).

Example Entities Regulated by CFTC
| Entity Type                         | Example                                                               |
| ----------------------------------- | --------------------------------------------------------------------- |
| Futures Commission Merchants (FCMs) | Firms executing or clearing futures trades                            |
| Swap Dealers                        | Entities dealing in swaps as a regular business activity              |
| Commodity Pool Operators            | Manage pooled investment funds focusing on commodities or derivatives |
| Major Swap Participants             | Large firms whose swaps activity poses systemic risk                  |

#### Dodd-Frank Wall Street Reform and Consumer Protection Act of 2010

The Dodd-Frank Wall Street Reform and Consumer Protection Act of 2010 significantly expanded the Commodity Futures Trading Commission's (CFTC) authority over the U.S. derivatives markets, particularly the swaps market. This was in response to the 2008 financial crisis, aiming to reduce systemic risk, increase transparency, and protect consumers.