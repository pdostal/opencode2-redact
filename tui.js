import { notices } from "./rpc.js";
export default {
  id: "opencode2-redact-tui",
  setup(ctx) {
    return ctx.client.rpc(notices).events.on("masked", ({data}) => {
      ctx.ui.toast.show({sessionID: data.sessionID, title: "Secret redaction",
        message: `Masked ${data.count} occurrence(s) in ${data.stage}.`});
    });
  }
};
