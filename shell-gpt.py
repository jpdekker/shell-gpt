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

def load_configuration():
    global APP_CONFIG
    config = configparser.ConfigParser()

    # MODIFIED: Default model name is now None, requiring config or argument
    default_model_name = None

    # Initialize API URL and token to None. They must come from the config file.
    APP_CONFIG['api_url'] = None
    APP_CONFIG['api_token'] = None
    APP_CONFIG['default_model'] = default_model_name # Initialize with None
    # Initialize dangerous patterns list
    APP_CONFIG['dangerous_patterns'] = []

    if os.path.exists(CONFIG_FILE_PATH):
        try:
            config.read(CONFIG_FILE_PATH)
            if 'API' in config:
                APP_CONFIG['api_url'] = config['API'].get('url')
                APP_CONFIG['api_token'] = config['API'].get('token')
            if 'Defaults' in config:
                # Get model from config, default is None if not found
                APP_CONFIG['default_model'] = config['Defaults'].get('model', default_model_name)
            # Read dangerous patterns from Security section
            if 'Security' in config:
                dangerous_patterns_str = config['Security'].get('dangerous_patterns', '')
                if dangerous_patterns_str:
                    # Split by comma and strip whitespace from each pattern
                    APP_CONFIG['dangerous_patterns'] = [p.strip() for p in dangerous_patterns_str.split(',') if p.strip()]
        except configparser.Error as e:
            print(f"Warning: Could not parse config file {CONFIG_FILE_PATH}: {e}", file=sys.stderr)
    else:
        print(f"Error: Configuration file {CONFIG_FILE_PATH} not found.", file=sys.stderr)
        # No need to exit here, checks will happen before API calls

load_configuration() # Load configuration when script starts

def signal_handler(sig, frame):
    print('\nExiting gracefully...')
    sys.exit(0)

# MODIFIED: Removed default value for model parameter and added checks
def get_command_explanation(command, model, api_url=None, api_token=None):
    try:
        # Use provided api_url/api_token if available, otherwise use config
        url = api_url if api_url else APP_CONFIG.get('api_url')
        token = api_token if api_token else APP_CONFIG.get('api_token')

        # MODIFIED: Check if model, url, or token are missing
        if not model:
             print("Error: Model not specified for explanation. Please provide a model via --model or in /etc/shell-gpt.conf.", file=sys.stderr)
             return None
        if not url or not token:
            print("Error: API URL or token not configured for explanation. Please check /etc/shell-gpt.conf or provide --url and --token.", file=sys.stderr)
            return None

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}" # Use the token variable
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
        print(f"Error getting explanation: {str(e)}", file=sys.stderr)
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
        print(f"Warning: Could not get system commands: {str(e)}", file=sys.stderr)
        return {
            'system': system,
            'commands': [],
            'shell': os.environ.get('SHELL', '/bin/bash')
        }

# MODIFIED: Removed default value for model parameter and added checks
def get_shell_command(wish, error_context=None, feedback=None, model=None, api_url=None, api_token=None):
    try:
        # Check for potentially malicious patterns from config
        dangerous_patterns = APP_CONFIG.get('dangerous_patterns', [])
        for pattern in dangerous_patterns:
            if pattern in wish.lower():
                print(f"\n⚠️ Warning: Potentially dangerous command pattern detected: {pattern}", file=sys.stderr)
                return None

        # Use provided api_url/api_token if available, otherwise use config
        url = api_url if api_url else APP_CONFIG.get('api_url')
        token = api_token if api_token else APP_CONFIG.get('api_token')

        # MODIFIED: Check if model, url, or token are missing
        if not model:
             print("Error: Model not specified for command generation. Please provide a model via --model or in /etc/shell-gpt.conf.", file=sys.stderr)
             return None
        if not url or not token:
            print("Error: API URL or token not configured for command generation. Please check /etc/shell-gpt.conf or provide --url and --token.", file=sys.stderr)
            return None

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}" # Use the token variable
        }

        # Get system context
        sys_info = get_system_info()
        system_prompt = f"""You are a {sys_info['system']} command generator. Context:
1. Operating System: {sys_info['system']}
2. Shell: {sys_info['shell']}
3. Available commands: {', '.join(sys_info['commands']) if sys_info['commands'] else 'standard unix commands'}
4. Guidelines:
- Output only a single command without any comments or alternatives
- Keep commands basic and executable
- Use 'nohup' or 'tmux' for long tasks
- Only use sudo when explicitly requested
Output the command only, no explanations or alternatives."""

        user_message = wish
        if error_context:
            user_message = f"The command '{wish}' failed with error: {error_context}. Suggest an improved version."
        elif feedback:
            user_message = f"The command should be different because: {feedback}. Original request: {wish}"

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
        return command
    except Exception as e:
        print(f"Error getting shell command: {str(e)}", file=sys.stderr)
        return None

# MODIFIED: Removed default value for model parameter and added checks
def execute_command(command, show_explanation=False, model=None, api_url=None, api_token=None):
    try:
        # Security checks before execution using patterns from config
        dangerous_patterns = APP_CONFIG.get('dangerous_patterns', [])
        for pattern in dangerous_patterns:
            if pattern in command.lower():
                print(f"\n⚠️ Warning: Potentially dangerous command pattern detected: {pattern}", file=sys.stderr)
                return None

        # Check for write operations to system directories (this check remains hardcoded for now)
        protected_paths = ['/etc', '/bin', '/sbin', '/usr/bin', '/usr/sbin', '/boot', '/lib', '/lib64']
        for path in command.split(): # Split command into parts to check paths more accurately
            if path in protected_paths and ('>' in command or '>>' in command):
                print(f"\n⚠️ Warning: Attempting to write to protected directory: {path}", file=sys.stderr)
                return None

        # MODIFIED: Check if model, url, or token are missing before explanation call
        if show_explanation:
            # Pass api_url and api_token to get_command_explanation
            # Check if model, url, or token are available for explanation
            url_exp = api_url if api_url else APP_CONFIG.get('api_url')
            token_exp = api_token if api_token else APP_CONFIG.get('api_token')
            if not model or not url_exp or not token_exp:
                 print("Warning: Cannot show explanation due to missing model, API URL, or token.", file=sys.stderr)
            else:
                explanation = get_command_explanation(command, model, url_exp, token_exp)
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
            print(f"\n❌ Command failed with error code: {process.returncode}", file=sys.stderr)
            print("\n🔄 Getting improved suggestion...")
            error_output = ''
            
            # Use provided api_url/api_token if available, otherwise use config
            url_suggest = api_url if api_url else APP_CONFIG.get('api_url')
            token_suggest = api_token if api_token else APP_CONFIG.get('api_token')

            if not model or not url_suggest or not token_suggest:
                print("Warning: Cannot get improved suggestion due to missing model, API URL, or token.", file=sys.stderr)
                return None
                
            improved_command = get_shell_command(command, error_output, model=model, api_url=url_suggest, api_token=token_suggest)
            if improved_command and improved_command != command:
                # Clean up the improved command
                improved_command = improved_command.strip('`').strip()
                if improved_command.startswith('bash\n') or improved_command.startswith('sh\n'):
                    improved_command = improved_command.split('\n', 1)[1]

                print(f"\n💡 Suggested improvement: {improved_command}")
                
                while True:  # Add loop for handling user interaction
                    if show_explanation:
                        url_exp2 = api_url if api_url else APP_CONFIG.get('api_url')
                        token_exp2 = api_token if api_token else APP_CONFIG.get('api_token')
                        if not model or not url_exp2 or not token_exp2:
                            print("Warning: Cannot show explanation for improved command due to missing model, API URL, or token.", file=sys.stderr)
                        else:
                            explanation = get_command_explanation(improved_command, model, url_exp2, token_exp2)
                            if explanation:
                                print(f"💭 What this does: {explanation}")
                                
                    confirm = input("\nTry the improved command? [y/N]: ")
                    if confirm.lower() == 'y':
                        execute_command(improved_command, show_explanation, model, api_url, api_token)
                        break
                    elif confirm.lower() == 'n':
                        feedback = input("\nWhat should be different? ")
                        if not feedback:
                            break
                            
                        print("\n🔄 Getting alternative command...")
                        url_alt = api_url if api_url else APP_CONFIG.get('api_url')
                        token_alt = api_token if api_token else APP_CONFIG.get('api_token')
                        
                        if not model or not url_alt or not token_alt:
                            print("Warning: Cannot get alternative command due to missing model, API URL, or token.", file=sys.stderr)
                            break
                            
                        new_command = get_shell_command(command, None, feedback, model, url_alt, token_alt)
                        if new_command and new_command != command:
                            new_command = new_command.strip('`').strip()
                            if new_command.startswith('bash\n') or new_command.startswith('sh\n'):
                                new_command = new_command.split('\n', 1)[1]

                            print(f"\n🔧 Alternative command: {new_command}")
                            if show_explanation:
                                url_exp3 = api_url if api_url else APP_CONFIG.get('api_url')
                                token_exp3 = api_token if api_token else APP_CONFIG.get('api_token')
                                if not model or not url_exp3 or not token_exp3:
                                    print("Warning: Cannot show explanation for alternative command due to missing model, API URL, or token.", file=sys.stderr)
                                else:
                                    explanation = get_command_explanation(new_command, model, url_exp3, token_exp3)
                                    if explanation:
                                        print(f"💭 What this does: {explanation}")
                                        
                            confirm = input("\nExecute this command? [y/N]: ")
                            if confirm.lower() == 'y':
                                execute_command(new_command, show_explanation, model, api_url, api_token)
                                break
        else:
            sys.exit(0)  # Exit successfully after command execution

    except KeyboardInterrupt:
        print('\nCommand interrupted by user', file=sys.stderr)
        process.terminate()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
    except Exception as e:
        print(f"Error executing command: {str(e)}", file=sys.stderr)

def explain_pipe(text, model=None, api_url=None, api_token=None):
    """Explain piped text content and suggest fixes"""
    try:
        # Use provided api_url/api_token if available, otherwise use config
        url = api_url if api_url else APP_CONFIG.get('api_url')
        token = api_token if api_token else APP_CONFIG.get('api_token')

        # MODIFIED: Check if model, url, or token are missing
        if not model:
             print("Error: Model not specified for pipe analysis. Please provide a model via --model or in /etc/shell-gpt.conf.", file=sys.stderr)
             return "Error: Model not specified."
        if not url or not token:
            print("Error: API URL or token not configured for pipe analysis. Please check /etc/shell-gpt.conf or provide --url and --token.", file=sys.stderr)
            return "Error: API URL or token not configured."

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}"
        }

        # Modified system prompt to request numbered suggestions
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": """You are an output analyzer. Analyze the output and provide up to 10 suggestions.
Format your response EXACTLY as follows:
Critical Issue: <brief description of the most critical issue>
Suspicious Activity: <any suspicious patterns or 'None detected'>

Suggestions (numbered 1-10):
1. Description: <what this suggestion does>
   Command: <exact command to execute>
2. Description: <what this suggestion does>
   Command: <exact command to execute>
(etc.)"""},
                {"role": "user", "content": f"Analyze this output and provide suggestions:\n{text}"}
            ]
        }

        response = requests.post(url, headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()
        analysis = result['choices'][0]['message']['content'].strip()

        # Store suggestions for later execution
        suggestions = []
        current_suggestion = None
        
        formatted_output = "\n💡 Analysis & Suggestions:\n"
        
        # Parse the response and extract suggestions
        for line in analysis.split('\n'):
            if line.startswith('Critical Issue:'):
                formatted_output += f"\n🔍 {line.replace('Critical Issue:', '').strip()}\n"
            elif line.startswith('Suspicious Activity:'):
                formatted_output += f"⚠️ {line.replace('Suspicious Activity:', '').strip()}\n"
            elif line.strip() and line[0].isdigit() and '. ' in line:
                # Extract suggestion number
                num = line.split('.')[0].strip()
                # Look for the next two lines for Description and Command
                next_lines = analysis.split('\n')[analysis.split('\n').index(line)+1:analysis.split('\n').index(line)+3]
                description = None
                command = None
                for nl in next_lines:
                    nl = nl.strip()
                    if nl.startswith('Description:'):
                        description = nl.replace('Description:', '').strip()
                    elif nl.startswith('Command:'):
                        command = nl.replace('Command:', '').strip()
                
                if description and command:
                    suggestions.append({
                        'number': int(num),
                        'description': description,
                        'command': command
                    })
                    formatted_output += f"\n{num}. {description}\n   🔧 {command}\n"

        # Add execution prompt if we have suggestions
        if suggestions:
            formatted_output += "\n📝 Enter the number of the suggestion to execute (or 'q' to quit): "
            
            # Handle user input for execution
            while True:
                try:
                    choice = input(formatted_output).strip().lower()
                    if choice == 'q':
                        break
                    
                    try:
                        num = int(choice)
                        # Find the selected suggestion
                        selected = next((s for s in suggestions if s['number'] == num), None)
                        if selected:
                            print(f"\n🔧 Executing suggestion {num}: {selected['command']}")
                            # Execute the command using the existing execute_command function
                            execute_command(selected['command'], True, model, api_url, api_token)
                            break
                        else:
                            print(f"\n❌ Invalid suggestion number. Please enter 1-{len(suggestions)} or 'q' to quit.")
                    except ValueError:
                        if choice != 'q':
                            print("\n❌ Please enter a valid number or 'q' to quit.")
                except KeyboardInterrupt:
                    print("\nOperation cancelled by user.")
                    break
        
        return formatted_output
    except Exception as e:
        print(f"Error analyzing output: {str(e)}", file=sys.stderr)
        return f"Error analyzing output: {str(e)}"


def main():
    signal.signal(signal.SIGINT, signal_handler)

    parser = argparse.ArgumentParser(description='Convert natural language to shell commands')
    parser.add_argument('-y', '--yes', action='store_true', help='Execute command without confirmation')
    parser.add_argument('-e', '--explain', action='store_true', help='Show command explanation')
    parser.add_argument('-p', '--pipe', action='store_true', help='Read from stdin and analyze it')
    # MODIFIED: Removed hardcoded default, now defaults to None if not in config
    parser.add_argument('-m', '--model', default=APP_CONFIG.get('default_model'), help='Model to use for command generation (default: from /etc/shell-gpt.conf)')
    # NEW: Add arguments for API URL and Token
    parser.add_argument('--url', help='Override API endpoint URL')
    parser.add_argument('--token', help='Override API token')
    parser.add_argument('command', nargs='*', help='The natural language command')

    args = parser.parse_args()

    # MODIFIED: Check if model is available after parsing args
    # This check is now less critical here as it's done before each API call,
    # but keeping it here provides an early exit for the most common case.
    if not args.model:
        print("Error: Model not specified. Please provide a model via --model or in /etc/shell-gpt.conf.", file=sys.stderr)
        sys.exit(1)

    # Handle pipe mode
    if args.pipe:
        if not sys.stdin.isatty():  # Check if there's piped input
            input_text = sys.stdin.read()
            if input_text.strip():
                # Pass args.model, args.url and args.token to explain_pipe
                explanation = explain_pipe(input_text, args.model, args.url, args.token)
                # explain_pipe now prints errors internally, so just print the result if not None
                if explanation and not explanation.startswith("Error:"):
                     print(f"\n💡 Analysis: {explanation}")
            sys.exit(0)
        else:
            print("Error: No piped input provided", file=sys.stderr)
            sys.exit(1)

    # Regular command mode
    if not args.command:
        parser.print_help()
        sys.exit(1)

    wish = ' '.join(args.command)
    print(f"💭 Understanding: {wish}")

    # Pass args.url and args.token to get_shell_command
    command = get_shell_command(wish, model=args.model, api_url=args.url, api_token=args.token)
    if command:
        print(f"🔧 Suggested command: {command}")

        if args.yes:
            # Pass args.url and args.token to execute_command
            execute_command(command, args.explain, args.model, args.url, args.token)
        else:
            while True:  # Loop for continuous suggestions
                if args.explain:
                    # Pass args.url and args.token to get_command_explanation
                    # get_command_explanation now prints errors internally
                    explanation = get_command_explanation(command, args.model, args.url, args.token)
                    if explanation: # Only print if explanation was successful
                        print(f"\n💡 What this does: {explanation}")
                confirm = input("\nExecute this command? [y/N]: ")
                if confirm.lower() == 'y':
                    # Pass args.url and args.token to execute_command
                    execute_command(command, False, args.model, args.url, args.token)  # Skip explanation since we already showed it
                    break  # Exit loop after execution attempt
                else:
                    feedback = input("\nWhat should be different? ")
                    if not feedback:  # Exit loop if no feedback given
                        break

                    print("\n🔄 Getting alternative command...")
                    # Pass args.url and args.token to get_shell_command
                    # get_shell_command now prints errors internally
                    new_command = get_shell_command(wish, None, feedback, args.model, args.url, args.token)
                    if new_command and new_command != command:
                        print(f"\n🔧 Alternative command: {new_command}")
                        if args.explain:
                            # Pass args.url and args.token to get_command_explanation
                            # get_command_explanation now prints errors internally
                            explanation = get_command_explanation(new_command, args.model, args.url, args.token)
                            if explanation: # Only print if explanation was successful
                                print(f"💭 What this does: {explanation}")
                        confirm = input("\nExecute this command? [y/N]: ")
                        if confirm.lower() == 'y':
                            # Pass args.url and args.token to recursive call
                            execute_command(new_command, show_explanation, args.model, args.url, args.token)
                            break  # Exit after executing
                        command = new_command  # Update current command for next iteration if not executed
                    else:
                        print("\n❌ Could not generate a different command. Please try different feedback.", file=sys.stderr)

if __name__ == "__main__":
    main()