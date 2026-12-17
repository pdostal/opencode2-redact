// OpenCode accepts the same plain contract returned by Rpc.define.
export const notices = {
  id: "redaction",
  methods: {},
  events: { masked: { schema: {
    type: "object",
    properties: {
      sessionID: {type:"string"}, source: {type:"string"}, count: {type:"integer"}, stage: {type:"string"},
      locations: {type:"array", items: {type:"string"}}
    },
    required: ["sessionID","source","count","stage"], additionalProperties: false
  } } }
};
