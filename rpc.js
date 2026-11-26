// OpenCode accepts the same plain contract returned by Rpc.define.
export const notices = {
  id: "redaction",
  methods: {},
  events: { masked: { schema: {
    type: "object",
    properties: { sessionID: {type:"string"}, count: {type:"integer"}, stage: {type:"string"} },
    required: ["sessionID","count","stage"], additionalProperties: false
  } } }
};
