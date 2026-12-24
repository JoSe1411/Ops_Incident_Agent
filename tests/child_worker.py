"""A real worker process for the kill tests. Usage: child_worker.py llm|tool|act <lease> <heartbeat> [config]

llm, tool: prints 'ready' in the middle of a step, then waits for a line on stdin to finish it.
act: prints 'ready' and carries out approved actions; config is JSON merged into config.toml.
"""

import json
import sys

from ops_agent import agent
from ops_agent.config import load_config
from ops_agent.providers import ModelReply
from ops_agent.worker import run_worker

mode, lease, beat = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
cfg = load_config()
cfg.raw["lease"].update(duration_s=lease, heartbeat_s=beat, demo_mode=False)
for section, values in json.loads(sys.argv[4] if len(sys.argv) > 4 else "{}").items():
    cfg.raw[section].update(values)


def pause() -> None:
    print("ready", flush=True)
    sys.stdin.readline()


class Model:
    name = "child"

    def call(self, system, messages, tools):
        if mode == "llm":
            pause()
        calls = [{"name": "find_errors", "arguments": {"source": s}} for s in ("rabbitmq", "ansible")]
        return ModelReply("child-1", tool_calls=calls, tokens_in=1, tokens_out=1)


real = agent.execute_tool


def execute_tool(cfg, run_id, name, args, **kwargs):
    if mode == "tool" and args == {"source": "ansible"}:
        pause()
    return real(cfg, run_id, name, args, **kwargs)


agent.execute_tool = execute_tool
if mode == "act":
    print("ready", flush=True)
run_worker(cfg, Model(), f"child-{json.dumps(mode)}", once=True)
