# Shell-GPT

Shell-GPT is a Python-based command-line utility that translates your natural language descriptions into executable shell commands. It leverages an AI model to understand your intent and suggest appropriate commands, explain them, and even help fix errors from previous commands or piped output.

## Features

*   **Natural Language to Shell Command:** Describe what you want to do, and Shell-GPT will suggest a command.
*   **Command Explanation:** Get a clear, concise explanation of what a suggested command does, including potential risks.
*   **Interactive Execution:** Review commands before execution, or run them directly.
*   **Error Handling & Improvement:** If a command fails, Shell-GPT can suggest an improved version.
*   **Piped Input Analysis:** Analyze output piped from other commands and get suggestions for fixes.
*   **Customizable AI Model:** Specify which AI model to use for command generation.
*   **Configuration File:** Centralized configuration for API details and default settings.

## Prerequisites

*   Python 3
*   `requests` library (`pip install requests`)
*   `configparser` library (usually built-in with Python 3)

## Configuration

Shell-GPT requires a configuration file located at `/etc/shell-gpt.conf` to function correctly. This file should contain your API endpoint details and default model preference.

Create the file `/etc/shell-gpt.conf` with the following content:

```ini
[API]
url = YOUR_API_ENDPOINT_URL
token = YOUR_API_TOKEN

[Defaults]
model = mistral:latest