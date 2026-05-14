import json
from typing import Dict, Any, List
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

def print_banner():
    banner = r"""
[bold magenta] \  \ [/bold magenta][bold cyan] \ [/bold cyan]     [bold white]_.--._[/bold white]      [bold cyan] / [/bold cyan][bold magenta] /  /[/bold magenta]
[bold magenta]  \  \ [/bold magenta][bold cyan] \ [/bold cyan]   [bold white].'      '.[/bold white]    [bold cyan]/ [/bold cyan][bold magenta] /  /[/bold magenta]
[bold magenta]   \  \ [/bold magenta][bold cyan] \ [/bold cyan] [bold white]/          \ [/bold white] [bold cyan]/ [/bold cyan][bold magenta] /  /[/bold magenta]
[bold magenta]___ \__\ [/bold magenta][bold cyan]__\ [/bold cyan][bold white]|          |[/bold white] [bold cyan]/__[/bold cyan][bold magenta] /__/ ___[/bold magenta]
[bold magenta]   \___ [/bold magenta][bold cyan]\__\ [/bold cyan][bold white]|          |[/bold white] [bold cyan]/__/[/bold cyan][bold magenta] ___/   [/bold magenta]
[bold cyan] ___   \ [/bold cyan][bold magenta]  \ [/bold magenta][bold white]\          /[/bold white] [bold magenta]  /[/bold magenta][bold cyan]   ___ [/bold cyan]
[bold cyan]    \__ \ [/bold cyan][bold magenta]__ \ [/bold magenta][bold white]'-.____.-'[/bold white] [bold magenta]__/[/bold magenta][bold cyan] __/    [/bold cyan]
[bold cyan]       \ [/bold cyan][bold magenta]  \ [/bold magenta] [bold white]/ o    o \ [/bold white] [bold magenta]/  [/bold magenta][bold cyan] /       [/bold cyan]
[bold magenta]       /[/bold magenta][bold cyan]   /[/bold cyan]  [bold white]\_  __  _/[/bold white]  [bold cyan]\   [/bold cyan][bold magenta]\       [/bold magenta]
[bold magenta]      /[/bold magenta][bold cyan]   /[/bold cyan]    [bold white]/ /  \ \ [/bold white]   [bold cyan]\   [/bold cyan][bold magenta]\      [/bold magenta]
[bold magenta]     |[/bold magenta][bold cyan]   |[/bold cyan]    [bold white]/ /    \ \ [/bold white]   [bold cyan]|   [/bold cyan][bold magenta]|     [/bold magenta]
[bold magenta]     |[/bold magenta][bold cyan]   |[/bold cyan]    [bold white]| |    | |[/bold white]    [bold cyan]|   [/bold cyan][bold magenta]|     [/bold magenta]
[bold magenta]     /[/bold magenta][bold cyan]   /[/bold cyan]    [bold white]/ /    \ \ [/bold white]   [bold cyan]\   [/bold cyan][bold magenta]\     [/bold magenta]
[bold magenta]    /[/bold magenta][bold cyan]   /[/bold cyan]                  [bold cyan]\   [/bold cyan][bold magenta]\    [/bold magenta]

[bold blue]
 __      __   _   _  _               _    
 \ \    / /__| |_| || |__ ___ __ __ | |__ 
  \ \/\/ / -_)  _| __ / _` \ V  V / | / / 
   \_/\_/\___|\__|_||_\__,_|\_/\_/  |_\_\ 
[/bold blue]
WebHawk - Advanced Web Reconnaissance & LFI Testing
"""
    console.print(banner)
    console.print("[bold red]DISCLAIMER: For educational and authorized security testing only.[/bold red]\\n")

def print_target_info(url: str, status_code: int, server: str = "Unknown", os_type: str = "Unknown"):
    console.print(f"[bold green][+][/bold green] Target: {url}")
    
    status_color = "green" if 200 <= status_code < 300 else "yellow" if 300 <= status_code < 400 else "red"
    console.print(f"[bold green][+][/bold green] Status: [{status_color}]{status_code}[/{status_color}]")
    console.print(f"[bold green][+][/bold green] Server: {server}")
    console.print(f"[bold green][+][/bold green] OS Detected: {os_type}\\n")

def print_technologies(technologies: List[Dict[str, str]]):
    console.print("[bold green][+][/bold green] Technologies detected:")
    if not technologies:
        console.print("    No specific technologies detected.")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Technology", style="cyan")
    table.add_column("Confidence", justify="center")
    table.add_column("Source", justify="center")
    table.add_column("Evidence")

    for tech in technologies:
        conf_color = "green" if tech["confidence"] == "High" else "yellow" if tech["confidence"] == "Medium" else "red"
        table.add_row(
            tech["name"],
            f"[{conf_color}]{tech['confidence']}[/{conf_color}]",
            tech["source"],
            tech["evidence"]
        )

    console.print(table)
    console.print("")

def print_security_headers(sec_headers: Dict[str, str]):
    console.print("[bold green][+][/bold green] Security headers:")
    for header, status in sec_headers.items():
        color = "green" if status == "Present" else "red"
        console.print(f"    {header}: [{color}]{status}[/{color}]")
    console.print("")

def export_json(filepath: str, data: Dict[str, Any]):
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        console.print(f"[bold green][+][/bold green] Results exported to {filepath}")
    except Exception as e:
        console.print(f"[bold red][!][/bold red] Failed to write JSON output: {str(e)}")
