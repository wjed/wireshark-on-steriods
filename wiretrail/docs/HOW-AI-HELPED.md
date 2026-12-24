# The AI behind it

AI played two very different parts here. It helped a lot to build the program. It does not decide anything inside the program.

## Building it

Most of the code, tests, sample traffic and documentation was written with [Claude Code](https://claude.com/claude-code), Anthropic's AI for programming. The owner of this repository set the goals, tried each version, reported what felt wrong, and decided what to build next.

What this means for trusting it:

- **It was tested against something other than itself.** Filters, statistics and stream numbers are compared with Wireshark's own command line tools, packet by packet. Decoding a file in parts was compared with decoding it whole on 502 of Wireshark's own sample captures: 98.9% of the packets are identical, and [every difference is explained](SPLIT.md).
- **The practice cases have a truth file.** The generator writes down what really happened. The detectors never see it, and the tests compare both.
- **Mistakes were found and are written down.** [REAL-TRAFFIC.md](REAL-TRAFFIC.md) lists wrong alerts on public recordings and what was changed.
- **No independent expert has reviewed the code yet.** Before real use, somebody has to.

The voices in the practice phone calls are computer speech, and say so.

## Inside it

**None by default.** Alerts, matches and the story come from rules with fixed limits. The limits are shown with each alert, and are in [detect.ts](../server/src/detect.ts) and [actions.ts](../server/src/actions.ts). The same recording always gives the same findings.

**Optional: a language model on your own computer.** If one is set up, you can ask in plain words and have a finding drafted. It was tried with gpt-oss-20b, an open model by OpenAI under the Apache 2.0 license, run by [llama.cpp](https://github.com/ggml-org/llama.cpp). It is not part of the download. The program accepts only a model on the same computer. Addresses elsewhere are refused.

What the model may do is narrow:

1. It proposes a filter. Wireshark's rules check it, and ordinary code works out the answer.
2. If it drafts text, code compares every number, time and name with the facts it cites, and drops sentences that do not match.
3. A person has to accept a draft before it can reach a report, and the report says so.

**How well it understands questions** was measured with gpt-oss-20b on twelve questions that had never been used to improve anything: for 6 the filter picked the right packets, and for the other 6 it did not (almost no overlap with the expected packets). One of those took the wrong computer. Twelve questions are few, so read this as "about half", not as a precise rate. That is why the filter, and the name of each computer in it, always stand above the answer. Drafted texts did better: of 19 claims about one case all matched the facts, and of 41 about another the check dropped 2.
