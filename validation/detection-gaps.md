[Test matrix](detection-test-matrix.md) · [Manual lab guide](manual-lab.md) · [Evidence audit](../reports/repository-audit.md)

# Detection gaps

## Recovery priorities

| Priority | Missing evidence or test | Decision it would change |
|---|---|---|
| 1 · SSH counts | Full six-document export from December 12 and both December 14 records, with file and journal originals | Whether rows can be linked to the same rejection and whether frequency rules overcount |
| 2 · Parent selection | Wazuh test output for the saved message and a changed-source control, before and after loading candidate rules | Whether 5716, 5760, 100200 or another rule wins on the installed version |
| 3 · Missing definitions | Original 100005 and 100503 XML, agent configuration and Sysmon policy, if retained | Whether historical conditions or exclusions can be reproduced exactly |
| 4 · Network | Request and reply capture, sensor rule list, native replay, complete EVE and index results | Which packets matched and whether threshold behavior agrees with the design |
| 5 · Windows | Event 1 exports with different direct parents, process GUIDs and local selection evidence | Whether ancestry is preserved and competing rules suppress a candidate |
| 6 · Files | Separate added, modified and deleted events, backup-path controls and writer telemetry | Whether all branches fire and whether the actor can be identified |
| 7 · Operations | Before and after health checks, validated rollback and retained benign baseline | Whether the pipeline survives a policy change and what normal volume looks like |

Missing historical artifacts are **EVIDENCE UNAVAILABLE**. New native and delivery checks are **NOT RUN**. New tests cannot restore historical provenance. The existing marker, echo request and rejection establish visibility for specific events. No incident-response action or performance measurement follows from those samples.

[SSH walkthrough](../demo/README.md) · [Improvement plan](../docs/15-limitations-and-improvements.md)
