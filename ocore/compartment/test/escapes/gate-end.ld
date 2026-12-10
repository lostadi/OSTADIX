/* An implicit linker script passed as a link input. ld silently lets it
   override gate.o's global symbols. */
__compart_gates_end = compart_gate + 1;
compart_gate_write = compart_gate;
compart_gate_now_ns = compart_gate;
compart_gate_halt = compart_gate;
