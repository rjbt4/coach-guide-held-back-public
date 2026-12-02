"""Challenge 0 - one identity-authenticated model request with a retained receipt (no keys)."""
import sys
from common import append, credential, env, principal

QUESTION = ("In one sentence, what could explain why an optimized entertainment staffing plan "
            "uses fewer staff than the published plan? Label it as a possibility, not a fact.")


def main() -> int:
    from azure.ai.projects import AIProjectClient
    model = env("FOUNDRY_MODEL")
    cred = credential()
    who = principal(cred)
    receipt = {"kind": "model-baseline", "deployment": model, "principal": who, "question": QUESTION}
    try:
        project = AIProjectClient(endpoint=env("FOUNDRY_PROJECT_ENDPOINT"), credential=cred)
        openai = project.get_openai_client().with_options(timeout=90)
        resp = openai.responses.create(model=model, input=QUESTION, max_output_tokens=4000)
        text = (resp.output_text or "").strip()
        if resp.status != "completed" or not text:
            raise RuntimeError(f"Response not usable: status={resp.status}, chars={len(text)}")
        entry = append({**receipt, "status": "succeeded", "response_id": resp.id, "answer_chars": len(text)})
        print(text, f"\n\nRECEIPT seq={entry['seq']} response_id={resp.id} principal={who}", sep="")
        return 0
    except Exception as error:  # explicit failure receipt, never a substitute answer
        entry = append({**receipt, "status": "failed", "error": f"{type(error).__name__}: {error}"[:500]})
        print(f"FAILED (receipt seq={entry['seq']}): {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
