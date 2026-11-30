// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeSet, HashMap};

use kat0_pipeline_protocol::model::{Definition, Snapshot, Status};
use leptos::{html, prelude::*};
use leptos_node_graph::{
    EditorRegistry,
    registry::{ConnectionEntry, PortEntry},
    types::{EditorConfig, PortDirection, PortId, PortType, Position},
    utils::rounded_polyline_path,
};
use leptos_use::{UseElementSizeReturn, use_element_size};

use crate::components::{
    JobButton, Tab, aria,
    icons::{ChevronDownIcon, StatusIcon},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Port(usize, PortDirection);

impl PortId for Port {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow;

impl PortType for Flow {
    fn compatible(_: &Self, _: &Self) -> bool {
        false
    }
    fn type_id(&self) -> String {
        "flow".into()
    }
    fn from_type_id(_: &str) -> Self {
        Self
    }
}

pub(crate) fn pipeline(
    definition: &Definition,
    snapshot: ReadSignal<Snapshot>,
    selected: RwSignal<Option<String>>,
) -> impl IntoView + use<> {
    // Keep the library's topology and ports, but draw the report's read-only routes
    // without the editor's fixed-radius turns or interactive controls.
    let registry = EditorRegistry::<usize, Port, usize, Flow>::new(
        EditorConfig::default(),
        Callback::new(|_| {}),
    );
    let node_ids: HashMap<_, _> = definition
        .jobs()
        .enumerate()
        .map(|(index, job)| (job.id.as_str(), index))
        .collect();
    let connections_map: HashMap<_, _> = definition
        .jobs()
        .flat_map(|job| {
            job.dependencies
                .iter()
                .map(move |from| (from.as_str(), job.id.as_str()))
        })
        .filter_map(|(from, to)| Some((*node_ids.get(from)?, *node_ids.get(to)?)))
        .enumerate()
        .map(|(id, (source_node, target_node))| {
            (
                id,
                ConnectionEntry {
                    id,
                    source: Port(source_node, PortDirection::Output),
                    target: Port(target_node, PortDirection::Input),
                },
            )
        })
        .collect();
    let connection_count = connections_map.len();
    let connections = registry.connections;
    connections.set(connections_map);
    let ports = registry.ports;

    let board = NodeRef::<html::Div>::new();
    let nodes: Vec<_> = definition
        .jobs()
        .map(|_| NodeRef::<html::Button>::new())
        .collect();
    let collapsed_groups = RwSignal::new(BTreeSet::<String>::new());
    let mut group_headers: HashMap<String, NodeRef<html::Button>> = HashMap::new();
    let mut job_to_group: HashMap<usize, String> = HashMap::new();

    let column_style = format!("--column-count: {}", definition.columns.len());
    let columns = definition
        .columns
        .iter()
        .enumerate()
        .map(|(index, column)| {
            let heading_id = format!("{}-column-{index}", Tab::Pipeline.panel_id());
            let mut group_counts: HashMap<&str, usize> = HashMap::new();
            for job in &column.jobs {
                if let Some(group) = job.matrix_group.as_deref() {
                    *group_counts.entry(group).or_insert(0) += 1;
                }
            }
            let mut emitted_groups = BTreeSet::<String>::new();
            let items = column
                .jobs
                .iter()
                .filter_map(|job| {
                    if let Some(group) = job.matrix_group.as_deref()
                        && group_counts.get(group).copied().unwrap_or(0) >= 2
                    {
                        if !emitted_groups.insert(group.to_owned()) {
                            return None;
                        }
                        let members: Vec<_> = column
                            .jobs
                            .iter()
                            .filter(|candidate| candidate.matrix_group.as_deref() == Some(group))
                            .filter_map(|candidate| {
                                let &node_index = node_ids.get(candidate.id.as_str())?;
                                let node = *nodes.get(node_index)?;
                                job_to_group.insert(node_index, group.to_owned());
                                Some((
                                    candidate.id.clone(),
                                    candidate.title.clone(),
                                    candidate.origin.clone(),
                                    node,
                                ))
                            })
                            .collect();
                        let header_node = *group_headers.entry(group.to_owned()).or_default();
                        let group_is_dynamic =
                            members.iter().any(|(_, _, origin, _)| origin.is_dynamic());
                        let member_ids: Vec<String> =
                            members.iter().map(|(id, _, _, _)| id.clone()).collect();
                        let member_ids_store = StoredValue::new(member_ids);
                        let member_count = members.len();
                        let group_key = StoredValue::new(group.to_owned());
                        let list_id = format!("matrix-group-{index}-{group}");
                        let is_collapsed = move || {
                            collapsed_groups
                                .with(|set| group_key.with_value(|key| set.contains(key)))
                        };
                        let group_status = Memo::new(move |_| {
                            snapshot.with(|run| {
                                member_ids_store.with_value(|ids| aggregate_group_status(run, ids))
                            })
                        });
                        let group_summary = Memo::new(move |_| {
                            snapshot.with(|run| {
                                member_ids_store.with_value(|ids| {
                                    let passed = ids
                                        .iter()
                                        .filter(|id| run.job_status(id) == Some(Status::Passed))
                                        .count();
                                    let failed = ids
                                        .iter()
                                        .filter(|id| run.job_status(id) == Some(Status::Failed))
                                        .count();
                                    if failed > 0 {
                                        format!("{member_count} matrix · {failed} failed")
                                    } else if passed == member_count {
                                        format!("{member_count} matrix · all passed")
                                    } else {
                                        format!("{member_count} matrix · {passed}/{member_count} passed")
                                    }
                                })
                            })
                        });
                        let group_attr = group.to_owned();
                        let group_label = group.to_owned();
                        return Some(view! {
                            <li class="matrix-group-item">
                                <div class="matrix-group" data-matrix-group=group_attr>
                                    <button
                                        class="matrix-group-header"
                                        type="button"
                                        node_ref=header_node
                                        aria-expanded=move || aria(!is_collapsed())
                                        aria-controls=list_id.clone()
                                        on:click=move |_| {
                                            collapsed_groups.update(|set| {
                                                group_key.with_value(|key| {
                                                    if !set.remove(key) {
                                                        set.insert(key.clone());
                                                    }
                                                });
                                            });
                                        }>
                                        <StatusIcon status=group_status/>
                                        <span class="matrix-group-text">
                                            <span class="matrix-group-name">
                                                {group_label}
                                                {group_is_dynamic.then(|| view! {
                                                    " "<span class="badge dynamic">"Dynamic"</span>
                                                })}
                                            </span>
                                            <span class="matrix-group-summary">{move || group_summary.get()}</span>
                                        </span>
                                        <span class="job-expander" aria-hidden="true">
                                            <ChevronDownIcon/>
                                        </span>
                                    </button>
                                    <ul class="job-list matrix-group-jobs" id=list_id role="list" hidden=is_collapsed>
                                        {members.into_iter().map(|(id, title, origin, node)| {
                                            let job_id = StoredValue::new(id);
                                            view! {
                                                <li>
                                                    <JobButton snapshot selected tab=Tab::Pipeline job_id title origin node/>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ul>
                                </div>
                            </li>
                        }.into_any());
                    }

                    let &node_index = node_ids.get(job.id.as_str())?;
                    let node = *nodes.get(node_index)?;
                    let job_id = StoredValue::new(job.id.clone());
                    Some(
                        view! {
                            <li>
                                <JobButton snapshot selected tab=Tab::Pipeline job_id title=job.title.clone() origin=job.origin.clone() node/>
                            </li>
                        }
                        .into_any(),
                    )
                })
                .collect_view();
            view! {
                <section class="stage-column" aria-labelledby=heading_id>
                    <h2 id=heading_id.clone()>{column.title.clone()}</h2>
                    <ul class="job-list" role="list">
                        {items}
                    </ul>
                </section>
            }
        })
        .collect_view();

    let UseElementSizeReturn { width, height } = use_element_size(board);
    Effect::new(move |_| {
        width.track();
        height.track();
        let collapsed = collapsed_groups.get();
        let Some(board) = board.get() else {
            return;
        };
        let board = board.get_bounding_client_rect();
        if board.width() == 0.0 {
            return;
        }

        let mut measured = HashMap::new();
        for (id, node) in nodes.iter().enumerate() {
            let target_node = job_to_group
                .get(&id)
                .filter(|group| collapsed.contains(*group))
                .and_then(|group| group_headers.get(group))
                .unwrap_or(node);
            let Some(button) = target_node.get() else {
                return;
            };
            let button = button.get_bounding_client_rect();
            let x = button.x() - board.x();
            let y = button.y() - board.y();
            let width = button.width();
            let height = button.height();
            for (direction, edge) in [
                (PortDirection::Input, x),
                (PortDirection::Output, x + width),
            ] {
                let port = Port(id, direction);
                measured.insert(
                    port,
                    PortEntry {
                        id: port,
                        node_id: id,
                        direction,
                        port_type: Flow,
                        position: Position::new(edge, y + height / 2.0),
                        slot_index: 0,
                        offset: None,
                    },
                );
            }
        }
        ports.set(measured);
    });

    view! {
        <div class="pipeline-scroll" role="region" aria-label="Pipeline stages" tabindex="0">
            <div class="pipeline" style=column_style node_ref=board>
                <svg class="connections" aria-hidden="true" focusable="false">
                    {(0..connection_count).map(|id| view! {
                        <path data-connection=id d=move || connections.with(|connections| {
                            let connection = connections.get(&id)?;
                            ports.with(|ports| {
                                let source = ports.get(&connection.source)?.position;
                                let target = ports.get(&connection.target)?.position;
                                Some(connection_path(source, target))
                            })
                        })/>
                    }).collect_view()}
                </svg>
                {columns}
            </div>
        </div>
    }
}

const STRAIGHT_EPSILON: f64 = 1.0;

fn aggregate_group_status(snapshot: &Snapshot, job_ids: &[String]) -> Status {
    let mut any_running = false;
    let mut any_failed = false;
    let mut any_cancelled = false;
    let mut any_passed = false;
    let mut any_skipped = false;
    for id in job_ids {
        match snapshot.job_status(id) {
            Some(Status::Running) => any_running = true,
            Some(Status::Failed) => any_failed = true,
            Some(Status::Cancelled) => any_cancelled = true,
            Some(Status::Passed) => any_passed = true,
            Some(Status::Skipped) => any_skipped = true,
            _ => {}
        }
    }
    if any_running {
        Status::Running
    } else if any_failed {
        Status::Failed
    } else if any_cancelled {
        Status::Cancelled
    } else if any_passed {
        Status::Passed
    } else if any_skipped {
        Status::Skipped
    } else {
        Status::Pending
    }
}

fn connection_path(source: Position, target: Position) -> String {
    let dy = target.y - source.y;
    let radius = ((target.x - source.x) / 2.0).min(dy.abs() / 2.0);
    if dy.abs() < STRAIGHT_EPSILON || radius <= 0.0 {
        let aligned_target = Position::new(target.x, source.y);
        return rounded_polyline_path(&[source, aligned_target], 0.0);
    }

    // Fit two quarter circles between the ports and leave a vertical run in the middle.
    let mid_x = source.x.midpoint(target.x);
    let turn_y = radius.copysign(dy);
    let sweep = u8::from(dy > 0.0);
    format!(
        "M {sx} {sy} H {out_x} A {radius} {radius} 0 0 {sweep} {mid_x} {out_y} \
         V {in_y} A {radius} {radius} 0 0 {reverse_sweep} {in_x} {ty} H {tx}",
        sx = source.x,
        sy = source.y,
        out_x = mid_x - radius,
        out_y = source.y + turn_y,
        in_y = target.y - turn_y,
        reverse_sweep = 1 - sweep,
        in_x = mid_x + radius,
        tx = target.x,
        ty = target.y,
    )
}
