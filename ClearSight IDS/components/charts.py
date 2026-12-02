import plotly.graph_objects as go


def style_chart(fig: go.Figure) -> go.Figure:
    fig.update_layout(
        template="plotly_white",
        height=420,
        margin=dict(l=40, r=40, t=60, b=40),
    )
    return fig