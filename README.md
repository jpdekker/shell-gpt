# Shell-GPT

Shell-GPT is a Python-based command-line utility that translates your natural language descriptions into executable shell commands. It leverages an AI model to understand your intent and suggest appropriate commands, explain them, and even help fix errors from previous commands or piped output.

## Installation

1.  **Clone the repository (if you haven't already):**
    ```bash
    git clone <repository_url> # Replace <repository_url> with the actual URL
    cd shell-gpt
    ```

2.  **Run the setup script:**
    The `setup.sh` script (located in the `shell-gpt` directory) will help you:
    *   Create a template configuration file at `/etc/shell-gpt.conf` (if it doesn't exist).
    *   Add an alias `sgpt` to your `~/.bashrc` for easy access to `shell-gpt.py`.

    Make the script executable and run it:
    ```bash
    chmod +x setup.sh
    ./setup.sh
    ```
    The script will guide you through the process. You'll likely need `sudo` privileges to create the configuration file in `/etc/`.

3.  **Configure API Details:**
    After running the setup script, if `/etc/shell-gpt.conf` was created or if you haven't configured it yet, you **MUST** edit it to include your API endpoint URL and token:
    ```bash
    sudo nano /etc/shell-gpt.conf
    ```
    Replace `YOUR_API_ENDPOINT_URL` and `YOUR_API_TOKEN` with your actual credentials.

4.  **Update Shell Environment:**
    For the `sgpt` alias to become active, source your `.bashrc` file or open a new terminal session:
    ```bash
    source ~/.bashrc
    ```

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

Shell-GPT uses a configuration file located at `/etc/shell-gpt.conf`. This file stores your API endpoint details, API token, default model, and custom prompts.

**Setup via Script:**
The recommended way to set up the initial configuration file is by running the `setup.sh` script as described in the "Installation" section. It will create a template file for you if one doesn't exist.

**Manual Configuration:**
If you prefer to create or manage the configuration file manually, ensure it has the following structure and content. You will need appropriate permissions (e.g., `sudo`) to create/edit `/etc/shell-gpt.conf`.

Example `/etc/shell-gpt.conf`:
```ini
[API]
url = YOUR_API_ENDPOINT_URL
token = YOUR_API_TOKEN

[Defaults]
model = mistral:latest

[Prompts]
explain_pipe_system_prompt = """You are an advanced system log and output analyzer. Your tasks are:
1.  Identify the MOST CRITICAL issue, error, or primary purpose evident in the provided text. This includes system errors, hardware failures (e.g., disk I/O errors, memory issues), software crashes, critical security alerts, or the main operational output.
2.  Suggest a single command to help diagnose or address the MOST CRITICAL issue, if applicable. For diagnostic commands, prefer tools like 'dmesg', 'smartctl', 'fsck', 'journalctl', etc., when relevant.
3.  Analyze the input text for any signs of suspicious activity. This includes unexpected behavior, misuse of commands, anomalous sequences, or patterns that could indicate an attempt to probe, exploit, compromise, or otherwise maliciously interact with the system.
    - Focus on the *potential intent and impact* of the observed activity.
    - Explain *why* something appears suspicious or unexpected.
Format your output clearly, using these headings:
Critical Issue: <description of the most critical system issue, error, or primary purpose. Be specific, e.g., "Disk I/O errors on /dev/sdd indicating potential hardware failure.">
Suspicious Activity Analysis: <"No suspicious activity detected." or a detailed description of any suspicious behavior found, explaining its potential implications (e.g., "Repeated failed login attempts from an unknown IP address suggest a possible brute-force attack."). This should not merely repeat the critical issue unless the critical issue itself is a direct result of suspicious activity.>
Suggested Command: <suggested command or "N/A" if no command is suitable, or if the issue requires physical intervention or broader system diagnostics beyond a single command (e.g., "Check physical disk /dev/sdd and consider replacement. Run smartctl -a /dev/sdd for detailed diagnostics.").>
"""
```

## Usage

Shell-GPT can be used in two main ways:

1.  **Direct Command Generation:**
    ```bash
    sgpt <your natural language command>
    ```
    Example:
    ```bash
    sgpt list all files in the current directory
    ```
    This will suggest a command (e.g., `ls -l`). You will be prompted to confirm execution unless you use the `-y` flag.

2.  **Piped Output Analysis:**
    ```bash
    <command> | sgpt -p
    ```
    Example:
    ```bash
    dmesg | sgpt -p
    ```
    This will analyze the output of the preceding command (`dmesg` in this case) and provide an explanation and a suggested fix if an issue is detected.

### Options

*   `-y`, `--yes`: Execute the suggested command without asking for confirmation. Use with caution!
*   `-e`, `--explain`: Show a brief explanation of the suggested command before execution (or before asking for confirmation).
*   `-p`, `--pipe`: Read input from stdin (pipe) and analyze it.
*   `-m`, `--model <model_name>`: Specify the model to use for the API call (e.g., `llama2`, `codellama`). Defaults to the model specified in the configuration file or `mistral:latest`.
*   `--url <api_url>`: **Override the API endpoint URL specified in `/etc/shell-gpt.conf`.** Useful for testing different endpoints or temporary changes.
*   `--token <api_token>`: **Override the API token specified in `/etc/shell-gpt.conf`.** Useful for testing with different credentials or temporary changes.