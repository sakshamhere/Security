
`Predictive AI`: Predictive AI systems are designed to make predictions or classifications based on input data. Examples include fraud detection, image recognition, and recommendation systems.

Key Threats to Predictive AI:

- `Evasion Attacks`: These attacks occur when an attacker crafts inputs that mislead the model, causing it to perform its task incorrectly.

- `Model Theft`: In this attack, the model’s parameters or functionality are stolen. 

- `Model Poisoning`: This involves the manipulation of data, the data pipeline, or the model training supply chain during the training phase (development phase).


`Generative AI`: Generative AI systems produce outputs such as text, images, or audio. Examples include large language models (LLMs) like ChatGPT and large vision models (LVMs) like DALL-E and MidJourney.

Key Threats to Generative AI:

- `Prompt Injection`: In this type of attack, the attacker provides the model with manipulative instructions aimed at achieving malicious outcomes or objectives.

-` Direct Runtime Model Theft`: Attackers target parts of the model or critical components like the system prompt. 

- `Insecure Output Handling:` Generative AI systems can be vulnerable to traditional injection attacks, leading to risks if the outputs are improperly handled or processed.

# Prompt Engineering

What is a prompt?

Prompt contains everything:

- Context
- Instructions
- Input Data
- Output Indicator

What we can do using prompt?

- Summarization
- Extraction
- Inference/Classification
- Transformation
- Expansion
- Conversation

# 2 Types of prompt

1. System Prompt

This tells them what task they need to perform and what tone and context they should use

2. User Prompt

This is users convesation which they should reply to


In case of OpenAI, you can give the role as system or user

### Ways to use Models

1. Using UI like we do in ChatGPT

2. Using APIs
- frameworks like LangChain
- Managed AI cloud services
- Amazon Bedrock
- Google Vertex
- Azure ML 


********************************************************

Conduct advanced adverserial testing on LLM and Agentic AI Workflows

Some common

- Prompt Injections
- Jailbreaking
- Model Inversion
- Data Poisoning
- guardrail bypass
- text replay


Agentic workflow 

- Excessive agency

Test autonomous agents for "excessive agency" vulnerabilities manipulating agents into performing unauthorised actions (eg executing SQL commands, escalating privileges, leaking PII etc)

Automated & Manual testing:

- leveraging tools like `Garak`



- identify AI-specific attack surfaces, and apply the OWASP Top 10 for LLMs.
- Tokenization vulnerabilities and exploitation techniques across different model families
- Master input and output filtering, guardrail implementation, and RAG-specific security controls