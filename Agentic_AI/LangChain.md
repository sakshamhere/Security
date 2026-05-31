
## About Langchain

1. Its an `Open-source` development framework for LLM applications

2. It has 2 diffrent packages ie `Python` and `Javascript`

3. There are `many components` which can be used in conjunction with each other

4. There are various `use cases ie common ways to combine components`

## Common Components

1. Models
    - model (ex OpenAI, Gemini, LLama etc) is the core AI system—a complex neural network (usually a Transformer) trained on massive text data to understand, process, and generate human-like language

2. Prompts      
    - A prompt is the input text, question, or instruction given to a Large Language Model (LLM) to elicit a specific output

3. Output Parser    
    - Output parsers combine prompt engineering and a parser that parses the output of LLM and converts it to a language construct to be used directly within the program. Also, the output parsers can validate the output against the expected format and ask the LLM to fix the errors if there are any. Many popular frameworks, such as `LangChain` and `LlamaIndex`, have implemented output parsers.

3. Indexes
    - In the context of large language models (LLMs), indexing is often done by converting text into numerical representations called vectors and storing them in a vector database for efficient, meaning-based searches

4. Memory       (diff type of buffer memory, as LLM itself if stateless)

4. Chains       
    - At a high level, a typical LLM chain consists of a series of interconnected components that work together to process user input and generate responses.
    
5. Agents