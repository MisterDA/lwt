(* trigger_broadcast_uaf.ml

   OCaml program that triggers the use-after-free bug in Lwt's Windows
   condition variable broadcast implementation.

   This demonstrates how an OCaml program using C stubs linked against
   lwt_unix.h can hit the bug. The scenario: a C library uses Lwt's threading
   primitives (lwt_unix_condition_*) for coordination between worker threads,
   calling broadcast to wake all waiters. This is a supported use case since
   lwt_unix.h is a public API.

   Build (on Windows with Lwt installed):
     ocamlfind ocamlopt -package lwt.unix -linkpkg \
       -cclib trigger_broadcast_stubs.c \
       trigger_broadcast_uaf.ml -o trigger_broadcast_uaf.exe

   What happens:
     The C stubs create multiple threads waiting on a shared condition variable
     using Lwt's lwt_unix_condition_wait. A broadcaster thread repeatedly calls
     lwt_unix_condition_broadcast. Because the wait nodes are stack-allocated
     and broadcast's iteration reads node->next AFTER calling SetEvent (which
     wakes the waiter and lets it destroy its stack frame), we get a
     use-after-free.
*)

(* External C functions defined in trigger_broadcast_stubs.c *)
external start_broadcast_torture : unit -> unit = "caml_start_broadcast_torture"
external stop_broadcast_torture : unit -> int = "caml_stop_broadcast_torture"

let () =
  (* Initialize Lwt_unix so the threading infrastructure is set up *)
  ignore (Lwt_main.run (Lwt.return_unit));

  Printf.printf "Starting broadcast UAF torture test...\n%!";
  Printf.printf "This uses lwt_unix_condition_broadcast (from lwt_unix.h)\n%!";
  Printf.printf "Running for 5 seconds. A crash = bug triggered.\n%!";

  start_broadcast_torture ();

  (* Let it run for 5 seconds *)
  Unix.sleep 5;

  let iterations = stop_broadcast_torture () in
  Printf.printf "Completed %d broadcast iterations without crashing.\n%!" iterations;
  Printf.printf "(The bug is a race; may need multiple runs or more threads.)\n%!"
