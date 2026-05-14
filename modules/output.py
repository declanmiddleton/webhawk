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

def print_technologies(technologies: List[Dict[str, Any]], mode: str = 'pro', explain: bool = False):
    console.print("[bold green][+][/bold green] Technologies detected:")
    if not technologies:
        console.print("    No specific technologies detected.")
        return

    if mode == 'ctf':
        for tech in technologies:
            console.print(f"    [bold cyan]{tech['name']}[/bold cyan] ({tech['confidence']})")
    else:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Technology", style="cyan")
        table.add_column("Confidence", justify="center")
        table.add_column("Evidence")
    
        for tech in technologies:
            conf_color = "green" if tech["confidence"] == "High" else "yellow" if tech["confidence"] == "Medium" else "red"
            table.add_row(
                tech["name"],
                f"[{conf_color}]{tech['confidence']}[/{conf_color}]",
                tech.get("evidence", "")
            )
    
        console.print(table)
        
        if explain:
            console.print("\\n[bold yellow]Explanations & Reasoning:[/bold yellow]")
            for tech in technologies:
                console.print(f"  [bold cyan]{tech['name']}[/bold cyan]:")
                console.print(f"    Reasoning: {tech.get('reasoning', 'No detailed reasoning provided.')}")
                if tech.get('sources'):
                    console.print(f"    Sources: {', '.join(tech['sources'])}")

    console.print("")

def print_security_headers(sec_headers: Dict[str, Any], mode: str = 'pro', explain: bool = False):
    console.print("[bold green][+][/bold green] Security headers:")
    for header, info in sec_headers.items():
        status = info['status']
        color = "green" if status == "Present" else "red"
        console.print(f"    {header}: [{color}]{status}[/{color}]")
        
        if explain and status == "Missing":
            console.print(f"      [dim]Meaning: {info['meaning']}[/dim]")
            console.print(f"      [dim]Why it matters: {info['why_it_matters']}[/dim]")
            console.print(f"      [dim]Recommendation: {info['recommendation']}[/dim]")
    console.print("")

def print_parameters(params: List[Dict[str, str]]):
    if not params:
        return
    console.print("[bold green][+][/bold green] Interesting parameters:")
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Parameter", style="cyan")
    table.add_column("Interest", justify="center")
    table.add_column("Reason")
    
    for p in params:
        col = "red" if p["interest"] == "High" else "yellow" if p["interest"] == "Medium" else "white"
        table.add_row(
            p["name"],
            f"[{col}]{p['interest']}[/{col}]",
            p["reason"]
        )
    console.print(table)
    console.print("")
