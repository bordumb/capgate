// In standalone projects installed via npm, import from "@capgate/sdk".
import { connector } from "../../../packages/sdk/src/index.mjs";
import { addNote } from "./add-note.mjs";

connector({ add_note: addNote });
