"""Python sample for the polyglot Phantm demo."""
import os


def run_report(cmd: str) -> None:
    # os.system("echo decoy") is only a comment.
    message = "os.system('echo decoy')"
    os.system(cmd)
