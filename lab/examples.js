/* Fixed public, noncredential educational messages. */
const EXAMPLES = Object.freeze([
  {
    "id": "abc",
    "label": "ASCII message",
    "message": "abc",
    "note": "Three ASCII bytes.",
    "bytes": [
      97,
      98,
      99
    ],
    "digest": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  },
  {
    "id": "abb",
    "label": "One-bit change",
    "message": "abb",
    "note": "The final byte changes from 63 to 62: one bit.",
    "bytes": [
      97,
      98,
      98
    ],
    "digest": "715edf8ba8729420cd4d1ce85ed61954a9f531f8c548df728c407effe839296d"
  },
  {
    "id": "ABC",
    "label": "Case change",
    "message": "ABC",
    "note": "Three uppercase ASCII bytes.",
    "bytes": [
      65,
      66,
      67
    ],
    "digest": "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78"
  },
  {
    "id": "empty",
    "label": "Empty message",
    "message": "",
    "note": "An empty byte sequence.",
    "bytes": [],
    "digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  {
    "id": "unicode",
    "label": "UTF-8 message",
    "message": "é",
    "note": "One visible character, two UTF-8 bytes.",
    "bytes": [
      195,
      169
    ],
    "digest": "4a99557e4033c3539de2eb65472017cad5f9557f7a0625a09f1c3f6e2ba69c4c"
  },
  {
    "id": "newline",
    "label": "Trailing LF",
    "message": "abc\n",
    "note": "Three letters followed by a newline.",
    "bytes": [
      97,
      98,
      99,
      10
    ],
    "digest": "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
  }
]);
