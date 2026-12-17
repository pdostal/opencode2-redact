import { notices } from "./rpc.js";
export default {
  id: "opencode2-redact-tui",
  setup(ctx) {
    return ctx.client.rpc(notices).events.on("masked", ({data}) => {
      const source = data.source === "user" ? "your prompt"
        : data.source === "shell" ? "shell output"
        : data.source === "prompt" ? "system instructions"
        : data.source?.startsWith("tool-input:") ? `${data.source.slice(11)} input`
        : data.source?.startsWith("tool:") ? `${data.source.slice(5)} output`
        : data.source ?? "session context";
      ctx.ui.toast.show({sessionID: data.sessionID, title: "Secret redaction",
        message: `Masked ${data.count} occurrence(s) in ${source}.`});
    });
  }
};
