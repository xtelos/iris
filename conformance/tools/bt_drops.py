"""P8-10 group 8: the tests that are dropped with a written reason, by module, where the reason holds for the whole group.

A reason here is about WHAT THE TEST OBSERVES, read from the test's own source, not about effort. Where a test could be a case and was
not converted yet, it is `pending` (the catch-all), never a drop.
"""
from gen_boundary_cases import case, drop, dup

drop("conformance_harness::*", "harness",
     "tests the conformance harness through its own CLI (record, replay, census); the harness is Python tooling with no Rust twin")
drop("ttl_tick::TestServeOverARealDescriptor::two_requests_written_in_one_write_are_both_answered", "unobservable",
     "asserts how two requests written in ONE write(2) are split by the reader: write boundaries are invisible to a line protocol, and the "
     "case runner writes line by line; the line-level equivalent is `bt-mcp-batch-reply-one-array` and the Rust line reader's unit test")
drop("ttl_tick::TestServeOverARealDescriptor::a_line_split_across_two_writes_is_reassembled", "unobservable",
     "asserts reassembly of a line split across two write(2) calls: below the boundary a case can write at; a Rust line-reader unit test")
drop("ttl_tick::TestServeOverARealDescriptor::an_unterminated_last_line_is_still_a_request", "unobservable",
     "asserts that a last line with no newline before EOF is still a request: the case runner always terminates a line; a Rust "
     "line-reader unit test")
drop("ttl_tick::TestTheTick::*", "timing",
     "asserts the reaper tick against an INJECTED clock or a patched interval (`IRIS_TICK`-style seams): timing the case runner cannot set; "
     "P8-13's test-only clock seam makes the tick exact, and the row that ports the tick owns the case")
drop("ttl_tick::TestAStopSkipsTheReapAndGoesStraightToCloseOwn::*", "white-box",
     "asserts that the reaper function is not CALLED when a stop was already requested: an in-process call count with no boundary form")
drop("ttl_tick::TestATickThatRaisesDoesNotEndTheServer::*", "stand-in",
     "needs a reaper that raises: a patched seam; reached at the boundary by P8-40's fault row")
drop("ttl_tick::TestTheDownloadsServiceRidesTheTick::*", "white-box",
     "asserts which thread or tick runs the downloads service and that a raising service does not end the server: patched seams, "
     "no boundary form")
dup("ttl_tick::TestServeOverARealDescriptor::a_batch_is_answered_as_a_list", "bt-mcp-batch-reply-one-array")
drop("ttl_tick::TestServeOverARealDescriptor::a_request_after_a_long_idle_gap_is_answered", "timing",
     "asserts an answer after an idle gap longer than the tick; the gap is wall time the case runner would have to sleep through, and the "
     "answer after it is the same ping the transport cases already pin")
case("ttl_tick::TestCancelledBeforeItStarted::a_cancel_for_a_finished_or_unknown_request_changes_nothing", "bt-mcp-cancel-finished-or-unknown")
