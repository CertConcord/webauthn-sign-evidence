// Reads the strings and brackets of a JSON text without parsing it. A regular expression that
// repeats a group over a string of several megabytes ends in a RangeError in Node.js, so the
// end of a string is searched here.

// The place after the string whose opening quotation mark is at start, or the end of the text
// if the string is not closed.
export function stringEnd(text, start) {
  for (let at = text.indexOf('"', start + 1); at !== -1; at = text.indexOf('"', at + 1)) {
    let first = at;
    while (text[first - 1] === '\\') first--;
    if ((at - first) % 2 === 0) return at + 1;
  }
  return text.length;
}

// Each string and bracket in its order, as its first character, its start and its end.
export function* jsonMarks(text) {
  const marks = /["[\]{}]/g;
  for (let match = marks.exec(text); match !== null; match = marks.exec(text)) {
    const end = match[0] === '"' ? stringEnd(text, match.index) : match.index + 1;
    yield [match[0], match.index, end];
    marks.lastIndex = end;
  }
}

// A rule of this component, which RFC 8259 section 9 permits: arrays and objects are nested at
// most 64 levels deep, and the outermost one is level 1. The levels are counted before the text
// is parsed, because parsers have limits of their own and do not agree on them.
export function nestedTooDeeply(text) {
  let depth = 0;
  for (const [mark] of jsonMarks(text)) {
    if (mark === '[' || mark === '{') depth++;
    else if (mark !== '"') depth--;
    if (depth > 64) return true;
  }
  return false;
}
