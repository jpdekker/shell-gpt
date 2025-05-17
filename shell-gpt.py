#!/usr/bin/env python3
import os
import sys
import subprocess
import requests
import json
import argparse
import signal
import platform
import configparser

# Configuration setup
CONFIG_FILE_PATH = '/etc/shell-gpt.conf'
APP_CONFIG = {}

# Default prompts (used if not found in config)
DEFAULT_EXPLAIN_PIPE_PROMPT = """You are an advanced system log and output analyzer. Your tasks are:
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

def load_configuration():
    global APP_CONFIG
    config = configparser.ConfigParser()
    
    # Default model name as a fallback
    default_model_name = "mistral:latest"

    # Initialize API URL and token to None. They must come from the config file.
    APP_CONFIG['api_url'] = None
    APP_CONFIG['api_token'] = None
    APP_CONFIG['default_model'] = default_model_name
    APP_CONFIG['explain_pipe_prompt'] = DEFAULT_EXPLAIN_PIPE_PROMPT # Initialize with default

    if os.path.exists(CONFIG_FILE_PATH):
        try:
            config.read(CONFIG_FILE_PATH)
            if 'API' in config:
                APP_CONFIG['api_url'] = config['API'].get('url')
                APP_CONFIG['api_token'] = config['API'].get('token')
            if 'Defaults' in config:
                APP_CONFIG['default_model'] = config['Defaults'].get('model', default_model_name)
            if 'Prompts' in config:
                APP_CONFIG['explain_pipe_prompt'] = config['Prompts'].get('explain_pipe_system_prompt', DEFAULT_EXPLAIN_PIPE_PROMPT)
        except configparser.Error as e:
            print(f"Warning: Could not parse config file {CONFIG_FILE_PATH}: {e}", file=sys.stderr)
    else:
        print(f"Error: Configuration file {CONFIG_FILE_PATH} not found.", file=sys.stderr)
        # No need to exit here, checks will happen before API calls

load_configuration() # Load configuration when script starts

def signal_handler(sig, frame):
    print('\nExiting gracefully...')
    sys.exit(0)

def get_command_explanation(command, model="mistral:latest"):
    try:
        url = APP_CONFIG.get('api_url')
        api_token = APP_CONFIG.get('api_token')

        if not url or not api_token:
            print("Error: API URL or token not configured. Please check /etc/shell-gpt.conf.", file=sys.stderr)
            return None

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_token}" # Use configured token
        }
        
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": "You are a Linux command explainer. Explain what this command does in a brief, clear way. Focus on potential impacts and risks if any exist. Keep it to one short sentence."},
                {"role": "user", "content": f"Explain this command: {command}"}
            ]
        }
        
        response = requests.post(url, headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()
        return result['choices'][0]['message']['content'].strip()
    except Exception as e:
        return None

def get_system_info():
    """Get system information for command context"""
    system = platform.system().lower()
    
    # Get available commands based on system
    try:
        if system == 'darwin':  # macOS
            process = subprocess.run(['compgen', '-c'], 
                                  shell=True, 
                                  stdout=subprocess.PIPE, 
                                  stderr=subprocess.PIPE,
                                  text=True,
                                  executable='/bin/bash')
            commands = set(process.stdout.split())
        else:  # Linux
            process = subprocess.run(['compgen', '-c'], 
                                  shell=True, 
                                  stdout=subprocess.PIPE, 
                                  stderr=subprocess.PIPE,
                                  text=True,
                                  executable='/bin/bash')
            commands = set(process.stdout.split())
            
        # Filter out blacklisted commands
        blacklist = {'groupadd', 'groupdel', 'groupmod', 'ifdown', 'ifup', 'killall',
                    'lvremove', 'mount', 'passwd', 'pkill', 'pvremove', 'reboot',
                    'route', 'service', 'shutdown', 'su', 'sysctl', 'systemctl',
                    'umount', 'useradd', 'userdel', 'usermod', 'vgremove',
                    'dd', 'mkfs', 'fsck', 'fdisk', 'mkswap', 'swapoff', 'swapon',
                    'losetup', 'dmsetup', 'blockdev', 'tune2fs', 'hdparm'}
        commands = commands - blacklist
        
        return {
            'system': system,
            'commands': sorted(list(commands)),
            'shell': os.environ.get('SHELL', '/bin/bash')
        }
    except Exception as e:
        print(f"Warning: Could not get system commands: {str(e)}")
        return {
            'system': system,
            'commands': [],
            'shell': os.environ.get('SHELL', '/bin/bash')
        }

def get_shell_command(wish, error_context=None, feedback=None, model="mistral:latest"):
    try:
        # Check for potentially malicious patterns in the user's wish
        dangerous_wish_patterns = ['rm -rf', '> /dev', '> /proc', ':(){ :|:& };:'] # Simpler list for the wish
        for pattern in dangerous_wish_patterns:
            if pattern in wish.lower():
                print(f"\n⚠️ Warning: Potentially dangerous pattern in your request: {pattern}")
                return None
        
        url = APP_CONFIG.get('api_url')
        api_token = APP_CONFIG.get('api_token')

        if not url or not api_token:
            print("Error: API URL or token not configured. Please check /etc/shell-gpt.conf.", file=sys.stderr)
            return None
            
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_token}"
        }
        
        # Get system context
        sys_info = get_system_info()
        system_prompt = f"""You are a {sys_info['system']} command generator. Your task is to provide a single, directly executable shell command based on the user's request.
Context:
1. Operating System: {sys_info['system']}
2. Shell: {sys_info['shell']}
3. Available commands: {', '.join(sys_info['commands']) if sys_info['commands'] else 'standard unix commands'}
Guidelines:
- CRITICALLY IMPORTANT: Respond with ONLY the raw command string and NOTHING ELSE.
- NO explanations, NO markdown (like ```bash ... ```), NO comments, NO alternatives, NO conversational text.
- The output MUST be a single command that can be directly executed in a shell.
- Keep commands basic and executable.
- Use 'nohup' or 'tmux' for long tasks if appropriate for a single command.
- Only use sudo when explicitly requested by the user.
- If the request is ambiguous or requires multiple steps not suitable for a single command, output "Error: Request is too complex or ambiguous for a single command."
Output the command only.
"""
        
        user_message = wish
        if error_context:
            user_message = f"The command '{wish}' failed with error: {error_context}. Suggest an improved single, directly executable command."
        elif feedback:
            user_message = f"The command should be different because: {feedback}. Original request: {wish}. Provide an improved single, directly executable command."
        
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message}
            ]
        }
        
        response = requests.post(url, headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()
        command = result['choices'][0]['message']['content'].strip()

        # --- Start of new cleanup logic ---
        # Remove common markdown code block fences
        if command.startswith("```bash"):
            command = command[len("```bash"):]
            if command.endswith("```"):
                command = command[:-len("```")]
        elif command.startswith("```"):
            command = command[len("```"):]
            if command.endswith("```"):
                command = command[:-len("```")]
        
        command = command.strip() # General strip

        # Take the first line if multiple lines are present, as the AI might still add extra text
        if '\n' in command:
            # Check if it looks like a command followed by explanation
            lines = command.split('\n')
            first_line_is_command = True # Assume first line is command
            # Heuristic: if subsequent lines are natural language, first line was likely the command
            if len(lines) > 1 and any(char.isalpha() for char in lines[1] if char.isascii()): # Check for letters
                 if ' ' in lines[1] and not any(c in lines[1] for c in ['=', '/', '-', '_', '.']): # Check for spaces, not typical in commands
                    command = lines[0].strip()


        # Final strip of any remaining backticks from the command itself
        command = command.strip('`').strip()
        # --- End of new cleanup logic ---

        if command.startswith("Error:"): # Check if AI indicated an error
            print(f"\nℹ️ AI: {command}")
            return None

        return command
    except Exception as e:
        print(f"Error getting shell command: {str(e)}", file=sys.stderr)
        return None

def execute_command(command, show_explanation=False, model="mistral:latest"):
    try:
        # Security checks before execution
        dangerous_patterns = ['rm -rf', '> /dev', '> /proc', ':(){ :|:& };:', '` ', '$(', '&&', '||', ';', '|']
        for pattern in dangerous_patterns:
            if pattern in command.lower():
                print(f"\n⚠️ Warning: Potentially dangerous command pattern detected: {pattern}")
                return None
                
        # Check for write operations to system directories
        protected_paths = ['/etc', '/bin', '/sbin', '/usr/bin', '/usr/sbin', '/boot', '/lib', '/lib64']
        for path in protected_paths:
            if path in command and ('>' in command or '>>' in command):
                print(f"\n⚠️ Warning: Attempting to write to protected directory: {path}")
                return None
        
        if show_explanation:
            explanation = get_command_explanation(command, model)
            if explanation:
                print(f"\n💡 What this does: {explanation}")

        # Remove any markdown formatting that might have come from the API
        command = command.strip('`').strip()
        if command.startswith('bash\n') or command.startswith('sh\n'):
            command = command.split('\n', 1)[1]
        
        process = subprocess.Popen(
            command,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # Line buffered
            universal_newlines=True
        )
        
        # Handle output in real-time
        while True:
            # Read stdout
            stdout_line = process.stdout.readline()
            if stdout_line:
                print(stdout_line, end='')
            
            # Read stderr
            stderr_line = process.stderr.readline()
            if stderr_line:
                print(stderr_line, end='', file=sys.stderr)
            
            # Check if process has finished
            if process.poll() is not None:
                # Read any remaining output
                for line in process.stdout:
                    print(line, end='')
                for line in process.stderr:
                    print(line, end='', file=sys.stderr)
                break
        
        if process.returncode != 0:
            print(f"\n❌ Command failed with error code: {process.returncode}")
            print("\n🔄 Getting improved suggestion...")
            # Store stderr for error context
            error_output = ''
            for line in process.stderr:
                error_output += line
            improved_command = get_shell_command(command, error_output, model=model)
            if improved_command and improved_command != command:
                # Clean up the improved command as well
                improved_command = improved_command.strip('`').strip()
                if improved_command.startswith('bash\n') or improved_command.startswith('sh\n'):
                    improved_command = improved_command.split('\n', 1)[1]
                    
                print(f"\n💡 Suggested improvement: {improved_command}")
                if show_explanation:
                    explanation = get_command_explanation(improved_command, model)
                    if explanation:
                        print(f"💭 What this does: {explanation}")
                confirm = input("\nTry the improved command? [y/N]: ")
                if confirm.lower() == 'y':
                    execute_command(improved_command, show_explanation, model)
                elif confirm.lower() == 'n':
                    feedback = input("\nWhat should be different? ")
                    if feedback:
                        print("\n🔄 Getting alternative command...")
                        new_command = get_shell_command(command, None, feedback, model)
                        if new_command and new_command != command:
                            # Clean up the new command
                            new_command = new_command.strip('`').strip()
                            if new_command.startswith('bash\n') or new_command.startswith('sh\n'):
                                new_command = new_command.split('\n', 1)[1]
                                
                            print(f"\n🔧 Alternative command: {new_command}")
                            if show_explanation:
                                explanation = get_command_explanation(new_command, model)
                                if explanation:
                                    print(f"💭 What this does: {explanation}")
                            confirm = input("\nExecute this command? [y/N]: ")
                            if confirm.lower() == 'y':
                                execute_command(new_command, show_explanation, model)
        else:
            sys.exit(0)  # Exit successfully after command execution
            
    except KeyboardInterrupt:
        print('\nCommand interrupted by user')
        process.terminate()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
    except Exception as e:
        print(f"Error executing command: {str(e)}")

def explain_pipe(text, model="mistral:latest"):
    """Explain piped text content, suggest fixes, and analyze for suspicious activity."""
    try:
        url = APP_CONFIG.get('api_url')
        api_token = APP_CONFIG.get('api_token')

        if not url or not api_token:
            print("Error: API URL or token not configured. Please check /etc/shell-gpt.conf.", file=sys.stderr)
            return f"Error: API URL or token not configured."

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_token}" # Use configured token
        }
        
        # Get the system prompt from config or use the default
        system_prompt_content = APP_CONFIG.get('explain_pipe_prompt', DEFAULT_EXPLAIN_PIPE_PROMPT)
        
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt_content},
                {"role": "user", "content": f"Analyze this output. Identify issues, suggest fixes if appropriate, and critically analyze for any suspicious or unexpected behavior that might indicate misuse or hacking attempts:\n{text}"}
            ]
        }
        
        response = requests.post(url, headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()
        analysis_text = result['choices'][0]['message']['content'].strip()
        
        # Format the output nicely
        formatted_output = "\n💡 Analysis & Fix:\n"
        
        # Initialize parts
        issue_desc = "N/A"
        suspicious_activity_info = "N/A"
        suggested_command = "N/A"

        lines = analysis_text.split('\n')
        for line in lines:
            if line.startswith("Critical Issue:"):
                issue_desc = line.replace("Critical Issue:", "").strip()
            elif line.startswith("Suspicious Activity Analysis:"):
                suspicious_activity_info = line.replace("Suspicious Activity Analysis:", "").strip()
            elif line.startswith("Suggested Command:"): # Changed from "Command:"
                suggested_command = line.replace("Suggested Command:", "").strip()
        
        formatted_output += f"\n🔍 Critical Issue: {issue_desc}\n" # Changed from "Issue:"
        formatted_output += f"⚠️ Suspicious Activity Analysis: {suspicious_activity_info}\n"
        if suggested_command and suggested_command.lower() != "n/a":
            formatted_output += f"🔧 Suggested Command: {suggested_command}\n" # Changed from "Suggested command:"
        
        return formatted_output
    except Exception as e:
        return f"Error analyzing output: {str(e)}"

def main():
    signal.signal(signal.SIGINT, signal_handler)
    
    # Check for essential configuration early
    if not APP_CONFIG.get('api_url') or not APP_CONFIG.get('api_token'):
        print("Critical Error: API URL or token is missing. Ensure it's set in /etc/shell-gpt.conf.", file=sys.stderr)
        sys.exit(1) # Exit if essential config is missing
    
    parser = argparse.ArgumentParser(description='Convert natural language to shell commands')
    parser.add_argument('-y', '--yes', action='store_true', help='Execute command without confirmation')
    parser.add_argument('-e', '--explain', action='store_true', help='Show command explanation')
    parser.add_argument('-p', '--pipe', action='store_true', help='Read from stdin and explain the content')
    parser.add_argument('-m', '--model', default='mistral:latest', help='Model to use for command generation (default: mistral:latest)')
    parser.add_argument('command', nargs='*', help='The natural language command')
    
    args = parser.parse_args()
    
    # Handle pipe mode
    if args.pipe:
        if not sys.stdin.isatty():  # Check if there's piped input
            input_text = sys.stdin.read()
            if input_text.strip():
                explanation = explain_pipe(input_text, args.model)
                print(f"\n💡 Analysis: {explanation}")
            sys.exit(0)
        else:
            print("Error: No piped input provided")
            sys.exit(1)
    
    # Regular command mode
    if not args.command:
        parser.print_help()
        sys.exit(1)
        
    wish = ' '.join(args.command)
    print(f"💭 Understanding: {wish}")
    
    command = get_shell_command(wish, model=args.model)
    if command:
        print(f"🔧 Suggested command: {command}")
        
        if args.yes:
            execute_command(command, args.explain, args.model)
        else:
            while True:  # Loop for continuous suggestions
                if args.explain:
                    explanation = get_command_explanation(command, args.model)
                    if explanation:
                        print(f"\n💡 What this does: {explanation}")
                confirm = input("\nExecute this command? [y/N]: ")
                if confirm.lower() == 'y':
                    execute_command(command, False, args.model)  # Skip explanation since we already showed it
                    break  # This break is not needed as execute_command will exit on success
                else:
                    feedback = input("\nWhat should be different? ")
                    if not feedback:  # Exit loop if no feedback given
                        break
                        
                    print("\n🔄 Getting alternative command...")
                    new_command = get_shell_command(wish, None, feedback, args.model)
                    if new_command and new_command != command:
                        print(f"\n🔧 Alternative command: {new_command}")
                        if args.explain:
                            explanation = get_command_explanation(new_command, args.model)
                            if explanation:
                                print(f"💭 What this does: {explanation}")
                        confirm = input("\nExecute this command? [y/N]: ")
                        if confirm.lower() == 'y':
                            execute_command(new_command, False, args.model)  # Skip explanation since we already showed it
                            break  # Exit after executing
                        command = new_command  # Update current command for next iteration if not executed
                    else:
                        print("\n❌ Could not generate a different command. Please try different feedback.")

if __name__ == "__main__":
    main()