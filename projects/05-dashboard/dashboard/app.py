"""GRC dashboard. Run: streamlit run dashboard/app.py -- --data data"""
import argparse
import datetime as dt
import pathlib
import sys

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from dashboard import data as d  # noqa: E402

# Status colors carry meaning only together with a text label.
STATUS_COLORS = {"pass": "#0aac23", "fail": "#dc3c3d",
                 "unknown": "#8c8c8c"}
SEVERITY_BLUE = "#2370cd"


def args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(
        pathlib.Path(__file__).resolve().parent.parent / "data"))
    ap.add_argument("--as-of")
    a, _ = ap.parse_known_args()
    return a


def main():
    a = args()
    as_of = (dt.date.fromisoformat(a.as_of) if a.as_of
             else dt.date.today())
    data = d.load(a.data)
    st.set_page_config(page_title="GRC status", layout="wide")
    st.title("Northgate claims platform: GRC status")
    st.caption("Automated results support control assessment. They do "
               "not replace it. Each section shows when its data was "
               "produced.")

    h = d.headline(data, as_of)
    cols = st.columns(5)
    cols[0].metric("Checks passing",
                   f"{h['checks_passing']} of {h['checks_total']}")
    cols[1].metric("Checks unknown", h["checks_unknown"])
    cols[2].metric("Overdue remediation items", h["overdue_items"])
    cols[3].metric(f"Open POA&M items ({h['poam_unassigned']} "
                   "unassigned)", h["poam_open"])
    cols[4].metric("Collectors needing attention",
                   h["collectors_unhealthy"])

    st.subheader("Control checks by family")
    fam = pd.DataFrame(d.control_status(data["results"]))
    long = fam.melt("family", var_name="result", value_name="checks")
    chart = alt.Chart(long).mark_bar(cornerRadiusEnd=4).encode(
        y=alt.Y("family:N", title=None),
        x=alt.X("checks:Q", title="Checks", stack=True,
                axis=alt.Axis(tickMinStep=1, format="d")),
        color=alt.Color("result:N", title="Result",
                        scale=alt.Scale(domain=list(STATUS_COLORS),
                                        range=list(STATUS_COLORS.values())),
                        sort=list(STATUS_COLORS)),
        order=alt.Order("result:N"),
        tooltip=["family", "result", "checks"],
    )
    st.altair_chart(chart, use_container_width=True)
    with st.expander("Table view"):
        st.dataframe(fam, hide_index=True)

    left, right = st.columns(2)
    with left:
        st.subheader("Overdue items by severity")
        sev = pd.DataFrame(d.overdue_by_severity(data["items"], as_of))
        st.altair_chart(alt.Chart(sev).mark_bar(
            cornerRadiusEnd=4, color=SEVERITY_BLUE).encode(
            x=alt.X("severity:N", sort=d.SEVERITY_ORDER, title=None,
                    axis=alt.Axis(labelAngle=0)),
            y=alt.Y("overdue:Q", title="Items",
                    axis=alt.Axis(tickMinStep=1, format="d")),
            tooltip=["severity", "overdue"]), use_container_width=True)
    with right:
        st.subheader("Open items by age")
        age = pd.DataFrame(d.aging(data["items"], as_of))
        st.altair_chart(alt.Chart(age).mark_bar(
            cornerRadiusEnd=4, color=SEVERITY_BLUE).encode(
            x=alt.X("age_days:N", sort=None, title="Days since detection",
                    axis=alt.Axis(labelAngle=0)),
            y=alt.Y("items:Q", title="Items",
                    axis=alt.Axis(tickMinStep=1, format="d")),
            tooltip=["age_days", "items"]), use_container_width=True)

    st.subheader("Most overdue")
    late = pd.DataFrame(d.overdue(data["items"], as_of))
    if late.empty:
        st.write("No overdue items.")
    else:
        st.dataframe(late[["item_id", "severity", "finding_id", "target",
                           "due", "days_overdue"]], hide_index=True)

    st.subheader("Collector health")
    st.dataframe(pd.DataFrame(data["freshness"]["collectors"])[
        ["name", "status", "age_hours", "detail"]], hide_index=True)

    st.subheader("Data as of")
    st.table(pd.DataFrame(
        [{"source": k, "produced": v}
         for k, v in d.data_dates(data).items()]))


main()
