#!/bin/bash

# Setup script for Shell-GPT

# --- Configuration ---
CONFIG_FILE_PATH="/etc/shell-gpt.conf"
SHELL_GPT_SCRIPT_PATH="/root/shell-gpt/shell-gpt.py" # Assuming script is at this location
ALIAS_CMD="sgpt"
USER_BASHRC="$HOME/.bashrc"

echo "Shell-GPT Setup Script"
echo "----------------------"

# --- 1. Create/Verify Configuration File ---
echo
echo "Step 1: Setting up configuration file ($CONFIG_FILE_PATH)..."

if [ -f "$CONFIG_FILE_PATH" ]; then
    echo "Configuration file already exists at $CONFIG_FILE_PATH."
    echo "Please ensure it contains your API URL and token."
    echo "Skipping creation."
else
    echo "Configuration file not found. Creating a template..."
    echo "You will need to enter your sudo password to create $CONFIG_FILE_PATH."
    
    sudo bash -c "cat > '$CONFIG_FILE_PATH'" << EOF
[API]
url = YOUR_API_ENDPOINT_URL
token = YOUR_API_TOKEN

[Defaults]
model = mistral:latest

[Prompts]
explain_pipe_system_prompt = \"\"\"You are an advanced system log and output analyzer. Your tasks are:
1.  Identify the MOST CRITICAL issue, error, or primary purpose evident in the provided text. This includes system errors, hardware failures (e.g., disk I/O errors, memory issues), software crashes, critical security alerts, or the main operational output.
2.  Suggest a single command to help diagnose or address the MOST CRITICAL issue, if applicable. For diagnostic commands, prefer tools like 'dmesg', 'smartctl', 'fsck', 'journalctl', etc., when relevant.
3.  Analyze the input text for any signs of suspicious activity. This includes unexpected behavior, misuse of commands, anomalous sequences, or patterns that could indicate an attempt to probe, exploit, compromise, or otherwise maliciously interact with the system.
    - Focus on the *potential intent and impact* of the observed activity.
    - Explain *why* something appears suspicious or unexpected.
Format your output clearly, using these headings:
Critical Issue: <description of the most critical system issue, error, or primary purpose. Be specific, e.g., "Disk I/O errors on /dev/sdd indicating potential hardware failure.">
Suspicious Activity Analysis: <"No suspicious activity detected." or a detailed description of any suspicious behavior found, explaining its potential implications (e.g., "Repeated failed login attempts from an unknown IP address suggest a possible brute-force attack."). This should not merely repeat the critical issue unless the critical issue itself is a direct result of suspicious activity.>
Suggested Command: <suggested command or "N/A" if no command is suitable, or if the issue requires physical intervention or broader system diagnostics beyond a single command (e.g., "Check physical disk /dev/sdd and consider replacement. Run smartctl -a /dev/sdd for detailed diagnostics.").>
\"\"\"
EOF

    if [ $? -eq 0 ]; then
        echo "Successfully created template configuration file at $CONFIG_FILE_PATH."
        echo "IMPORTANT: You MUST edit this file to add your API URL and token."
        echo "Example: sudo nano $CONFIG_FILE_PATH"
    else
        echo "ERROR: Failed to create configuration file. Please check permissions or ensure sudo access."
    fi
fi

# --- 2. Setup Alias ---
echo
echo "Step 2: Setting up alias '$ALIAS_CMD' in $USER_BASHRC..."

if [ ! -f "$SHELL_GPT_SCRIPT_PATH" ]; then
    echo "ERROR: Shell-GPT script not found at $SHELL_GPT_SCRIPT_PATH."
    echo "Please ensure the script is present and the path is correct in this setup script."
else
    if grep -Fxq "alias $ALIAS_CMD='python3 $SHELL_GPT_SCRIPT_PATH'" "$USER_BASHRC"; then
        echo "Alias '$ALIAS_CMD' already exists in $USER_BASHRC."
    elif grep -q "alias $ALIAS_CMD=" "$USER_BASHRC"; then
        echo "An alias for '$ALIAS_CMD' already exists in $USER_BASHRC but with a different command."
        echo "Please check $USER_BASHRC manually."
        echo "Skipping alias addition to avoid conflicts."
    else
        echo "Adding alias '$ALIAS_CMD' to $USER_BASHRC..."
        echo -e "\n# Alias for Shell-GPT (added by setup script)" >> "$USER_BASHRC"
        echo "alias $ALIAS_CMD='python3 $SHELL_GPT_SCRIPT_PATH'" >> "$USER_BASHRC"
        
        if [ $? -eq 0 ]; then
            echo "Successfully added alias '$ALIAS_CMD'."
            echo "To use it, run 'source $USER_BASHRC' or open a new terminal."
        else
            echo "ERROR: Failed to add alias to $USER_BASHRC. Please check file permissions."
        fi
    fi
fi

echo
echo "----------------------"
echo "Setup complete."
echo "Important next steps:"
echo "1. If the configuration file $CONFIG_FILE_PATH was created or not yet configured, edit it NOW:"
echo "   sudo nano $CONFIG_FILE_PATH"
echo "   (You need to replace YOUR_API_ENDPOINT_URL and YOUR_API_TOKEN with actual values)"
echo "2. If the alias '$ALIAS_CMD' was added or if you want to ensure it's active, reload your shell configuration:"
echo "   source $USER_BASHRC"
echo "   (Or simply open a new terminal window)"
echo "3. You can then use Shell-GPT by typing '$ALIAS_CMD your wish ...'"