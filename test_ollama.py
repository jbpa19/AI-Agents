from ollama import chat

response = chat(
    model="qwen3:1.7b",
    messages=[
        {
            "role": "user",
            "content": "Explica qué es un sistema multiagente."
        }
    ]
)

print(response.message.content)
