"""LangGraph pipeline: triage -> (benign shortcut | investigate -> respond)."""
from typing import TypedDict, Optional
from langgraph.graph import StateGraph, END
from . import agents, features


class SOCState(TypedDict):
    message: dict
    features: Optional[dict]
    triage: Optional[dict]
    investigation: Optional[dict]
    response: Optional[dict]


def n_triage(s):
    f = features.extract(s["message"])
    return {"features": f, "triage": agents.triage(f)}


def n_investigate(s):
    text = f"{s['message'].get('subject','')} {s['message'].get('body','')}"
    return {"investigation": agents.investigate(s["features"], text)}


def n_respond(s):
    return {"response": agents.respond(s["triage"], s.get("investigation"), s["features"])}


def route(s):
    return "shortcut" if s["triage"]["risk_level"] == "benign" else "investigate"


g = StateGraph(SOCState)
g.add_node("triage", n_triage); g.add_node("investigate", n_investigate); g.add_node("respond", n_respond)
g.add_node("shortcut", n_respond)
g.set_entry_point("triage")
g.add_conditional_edges("triage", route, {"investigate": "investigate", "shortcut": "shortcut"})
g.add_edge("investigate", "respond"); g.add_edge("respond", END); g.add_edge("shortcut", END)
app_graph = g.compile()


def analyze(message: dict) -> dict:
    out = app_graph.invoke({"message": message})
    return {"features": out["features"], "triage": out["triage"],
            "investigation": out.get("investigation"), "response": out["response"]}
