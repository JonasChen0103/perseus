// The state that the parts of the viewer share: the run on screen, and what the page is doing with it.
export const S = {
  // ---- the run on screen
  run: null, // its id
  events: [], // every event received so far, kept so that the run can be drawn again in the other language
  items: [], // the rows of the trace that can be selected: the model's steps and notes
  sel: -1, // which of them is selected, -1 for none
  follow: true, // the selection moves on to each new row
  stage: Object.create(null), // the state of each stage, by its id
  sample: null, // the event that describes the sample
  functions: null, // how many functions the decompiler found
  map: null, // the event that describes the sample's bytes
  table: null, // the first and last address of the config table
  report: null, // the event that carries the report and its verification
  fallback: null, // what the extractor found on its own, when no report was handed in
  lang: null, // the language the model was asked to write in
  live: false, // more events are still to come
  replaying: false, // the run is a recording being played
  status: ["status_idle", ""], // the word in the status line and the class that colours its mark

  // ---- the page
  showingRun: false, // a run is on screen, not the start page
  homeState: null, // what the backend last said about samples and past runs
  preview: null, // the sample under the pointer on the start page
  following: null, // the id of the run in progress that the page is following
  rate: 4, // the replay speed
  paused: false, // the replay is paused
  clockTimer: null, // the interval that moves the clock of a run in progress
};
