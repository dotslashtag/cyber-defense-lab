"""Stand-in agent: answers well only when skills are in the prompt."""
import sys

prompt = sys.stdin.read()
if "<skill " in prompt:
    print("Decoded: IEX DownloadString from 203.0.113.10, spawned by WINWORD. Disposition: true positive.")
else:
    print("Disposition: benign")
