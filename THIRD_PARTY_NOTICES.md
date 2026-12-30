# Third-party notices

The MIT license in `LICENSE` covers this project's own code, prompts and documentation. It does not cover the items below.

## Data included in this repository

### `config/action_types.json`

Documented `ActionType` values, copied from the [KQL Validator](https://github.com/f-bader/KQLValidator) project at the commit recorded in the file. KQL Validator normalizes them from the action type data published at [xdrinternals.com](https://xdrinternals.com). KQL Validator is MIT licensed, and its notice has to stay with the data (the file also carries it):

```
MIT License

Copyright (c) 2026 KQL Validator contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### `config/defender_columns.json` and `config/defender_tables.json`

Table names, column names and column types of Microsoft Defender XDR Advanced Hunting, taken from the reference pages on [Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables). No descriptions or other page text are included. Microsoft's documentation belongs to Microsoft and is subject to the [Microsoft Learn terms of use](https://learn.microsoft.com/en-us/legal/termsofuse); this project claims no rights in it and grants none. `tools/refresh_schema.py` regenerates the column file from the source.

## Software used but not included

| Component | Licence |
|---|---|
| [`@kusto/language-service-next`](https://www.npmjs.com/package/@kusto/language-service-next) (Microsoft), installed by `npm ci` | MIT |
| [Kusto emulator](https://aka.ms/adx.emulator.license) container image (Microsoft), pulled by hand | Microsoft Software License Terms: no commercial, non-profit or revenue-generating use, no live operating environment |
| [requests](https://pypi.org/project/requests/) | Apache-2.0 |
| [urllib3](https://pypi.org/project/urllib3/) | MIT |
| [pytest](https://pypi.org/project/pytest/) (tests only) | MIT |

Microsoft, Microsoft Defender and Kusto are names of Microsoft Corporation. This project is not affiliated with or endorsed by Microsoft or by any of the intelligence sources it reads.
