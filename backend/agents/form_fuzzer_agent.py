"""Form-fuzzing entry point, currently disabled pending authorization controls."""


def fuzz_forms(crawl_data: dict, authorized: bool = False, progress_callback=None) -> dict:
    forms = crawl_data.get("forms", [])
    result = {
        "forms_tested": 0,
        "xss_findings": [],
        "sqli_findings": [],
        "errors": [],
        "authorized": False,
        "submissions_logged": 0,
    }

    if not forms:
        message = "No forms found; form fuzzing skipped"
    else:
        message = (
            "Ignoring the client authorization claim; form fuzzing is disabled "
            "pending target-scoped authorization controls"
            if authorized
            else "Form fuzzing is disabled pending target-scoped authorization controls"
        )
        result["errors"].append(message)

    if progress_callback:
        progress_callback("fuzz", message, crawl_data.get("url", ""))

    return result
