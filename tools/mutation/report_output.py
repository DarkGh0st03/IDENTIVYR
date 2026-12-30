"""Faults for what a report command writes, and for its exit status when the disk is full or the pipe is closed.

Run: mutate_module.py apps/core-app report_output.py   # it starts one PostgreSQL
"""

P = "io.identivyr.app.core."
FAST = [P + "command.ReportOutputTest"]
SLOW = [P + "access.ReportCommandsIT"]

O = "ReportOutput.java"
T = "killed"


def ignored(name, file, variable):
    """The command writes as it did before: nobody asks the stream whether it took the document."""
    call = f'ReportOutput.write(json, System.getenv("{variable}"));'
    return (f"{name}: a cut report is a success", file, call, "System.out.write(json);\n            System.out.write('\\n');\n            System.out.flush();", T)


FAULTS = [
    ("output: nobody asks the stream", O, "if (System.out.checkError())", "System.out.flush();\n        if (false)", T),
    ("output: asked before the document is written", O, "        System.out.write(document);\n",
     "        boolean failed = System.out.checkError();\n        System.out.write(document);\n        if (!failed) {\n            return;\n        }\n", T),
    ("output: no line end", O, "        System.out.write('\\n');\n", "", T),
    ("output: a blank name is a file", O, " && !file.isBlank()", "", T),
    ("output: the file is ignored", O, "file != null && ", "false && file != null && ", T),
    ("output: the file and standard output", O, "            return;\n", "", T),
    ("owners-report: a cut report is a success", "OwnersReport.java", 'ReportOutput.write(out, environment.get("IDENTIVYR_OWNERS_REPORT"));',
     "System.out.write(out);\n                System.out.write('\\n');\n                System.out.flush();", T),
    ("owners-report: the variable of another command", "OwnersReport.java", '"IDENTIVYR_OWNERS_REPORT"', '"IDENTIVYR_PROJECTION_REPORT"', T),
    ignored("projection-report", "ProjectionReport.java", "IDENTIVYR_PROJECTION_REPORT"),
    ignored("identity-report", "IdentityReport.java", "IDENTIVYR_IDENTITY_REPORT"),
    ignored("access-report", "AccessReport.java", "IDENTIVYR_ACCESS_REPORT"),
    ignored("inverse-access-report", "InverseAccessReport.java", "IDENTIVYR_INVERSE_ACCESS_REPORT"),
    ignored("directory-membership-report", "DirectoryMembershipReport.java", "IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT"),
    ("projection-report: the variable of another command", "ProjectionReport.java", '"IDENTIVYR_PROJECTION_REPORT"', '"IDENTIVYR_IDENTITY_REPORT"', T),
    ("identity-report: the variable of another command", "IdentityReport.java", '"IDENTIVYR_IDENTITY_REPORT"', '"IDENTIVYR_PROJECTION_REPORT"', T),
    ("access-report: the variable of another command", "AccessReport.java", '"IDENTIVYR_ACCESS_REPORT"', '"IDENTIVYR_INVERSE_ACCESS_REPORT"', T),
    ("inverse-access-report: the variable of another command", "InverseAccessReport.java", '"IDENTIVYR_INVERSE_ACCESS_REPORT"', '"IDENTIVYR_ACCESS_REPORT"', T),
    ("directory-membership-report: the variable of another command", "DirectoryMembershipReport.java", '"IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT"',
     '"IDENTIVYR_ACCESS_REPORT"', T),
]
