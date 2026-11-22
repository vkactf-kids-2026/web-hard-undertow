"use strict";

attachGame((ticket) => {
  const entry = byId("entry");
  entry.href = ticket.entry;
  entry.textContent = ticket.entry;
  byId("reference-record").textContent = ticket.reference.record;
  byId("reference-lane").textContent = ticket.reference.lane;
  byId("reference-value").textContent = ticket.reference.value;
});
