------------------------- MODULE Protocol -------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS N, K, I, Limit, M, Mutant
VARIABLE x
v == <<x>>
Init == x = [phase |-> "idle", ledger |-> 1, op |-> 1, actor |-> 1,
    effects |-> 0, receipt |-> FALSE, audit |-> 0, conflict |-> FALSE,
    expired |-> FALSE, writer |-> 1, committedBy |-> 0, owners |-> {}, generation |-> 1,
    failures |-> 0, uncertain |-> FALSE, isolated |-> FALSE, checked |-> FALSE,
    destination |-> 1, verified |-> FALSE, source |-> TRUE, target |-> FALSE,
    rollback |-> FALSE, merge |-> FALSE, queue |-> 1..N, served |-> {}, other |-> 0]
Begin == /\ x.phase = "idle"
         /\ \E p \in 1..N, k \in 1..K, i \in 1..I :
            x' = [x EXCEPT !.phase="pending", !.actor=p, !.ledger=k, !.op=i, !.destination=k]
Apply == /\ x.phase="pending"
         /\ x'= [x EXCEPT !.phase="written", !.effects=@+1, !.committedBy=x.writer,
                  !.receipt=Mutant # 2, !.audit=IF Mutant=4 THEN 0 ELSE 1, !.merge=Mutant=14]
Replay == /\ M \in {2,7} /\ x.phase="written"
          /\ x'=[x EXCEPT !.phase="ack", !.effects=IF Mutant=1 THEN @+1 ELSE @,
                  !.conflict=Mutant=3]
Expired == /\ x.phase="pending" /\ M \in {1,7}
           /\ x'=[x EXCEPT !.phase="denied", !.expired=TRUE, !.effects=IF Mutant=5 THEN 1 ELSE 0]
Crash == /\ M \in {3,4,5,7} /\ x.phase \in {"pending","written","recovering"}
         /\ x.failures<Limit
         /\ x'=[x EXCEPT !.phase="unknown", !.owners={}, !.uncertain=TRUE,
                  !.isolated=TRUE, !.checked=FALSE, !.failures=@+1]
Take == /\ x.phase="unknown"
        /\ \E p \in 1..N : x'=[x EXCEPT !.owners={p},!.phase="recovering",!.generation=@+1]
Contend == /\ x.phase="recovering" /\ Mutant=7
           /\ \E p \in (1..N) \ x.owners : x'=[x EXCEPT !.owners=@ \cup {p}]
Premature == /\ x.phase="unknown" /\ Mutant \in {8,9}
             /\ x'=[x EXCEPT !.phase=IF Mutant=8 THEN "written" ELSE "idle", !.isolated=Mutant=8]
Resolve == /\ x.phase="recovering"
           /\ x'=[x EXCEPT !.phase="verified",!.uncertain=FALSE,!.checked=TRUE,!.owners={}]
Release == /\ x.phase="verified"
           /\ x'=[x EXCEPT !.phase=IF x.receipt THEN "ack" ELSE "retry", !.isolated=FALSE]
OldWriter == /\ x.phase="verified" /\ M \in {4,7} /\ (x.writer=x.generation \/ Mutant=6)
             /\ x'=[x EXCEPT !.committedBy=x.writer, !.phase="late"]
Other == /\ M \in {5,7} /\ K>1 /\ x.other=0
         /\ x'=[x EXCEPT !.other=1, !.destination=IF Mutant=10 THEN 3-x.ledger ELSE x.ledger]
Stage == /\ M \in {6,7} /\ x.phase="ack"
         /\ x'=[x EXCEPT !.phase="staged", !.verified=Mutant # 11]
Fence == /\ x.phase="staged" /\ x'=[x EXCEPT !.source=Mutant=12, !.phase="fenced"]
Switch == /\ x.phase="fenced"
          /\ x'=[x EXCEPT !.phase="switched", !.target=TRUE]
Restore == /\ x.phase="switched"
           /\ x'=[x EXCEPT !.phase="quarantined",!.rollback=TRUE,!.target=Mutant=13]
Deliver == /\ x.phase="written" /\ Mutant # 15
           /\ x'=[x EXCEPT !.phase="ack"]
Serve == /\ x.queue # {} /\ x.phase \in {"retry","ack","denied","switched","quarantined"}
         /\ \E p \in x.queue : x'=[x EXCEPT !.queue=@ \ {p}, !.served=@ \cup {p}]
Advance == Begin \/ Apply \/ Take \/ Resolve \/ Release \/ Deliver \/ Fence \/ Switch \/ Serve
Done == /\ x.queue={} /\ UNCHANGED x
Next == Done \/ Advance \/ Crash \/ Expired \/ Replay \/ Contend \/ Premature \/ OldWriter \/ Other \/ Stage \/ Restore
Spec == Init /\ [][Next]_v /\ WF_v(Advance) /\ WF_v(Other)
S01 == x.effects <= 1
S02 == x.phase="written" /\ ~x.uncertain => x.receipt
S03 == ~x.conflict
S04 == x.receipt => x.audit=1
S05 == x.expired => x.effects=0
S06 == x.phase="late" => x.committedBy=x.generation
S07 == Cardinality(x.owners)<=1
S08 == x.uncertain => x.phase # "written"
S09 == x.uncertain => x.isolated
S10 == x.destination=x.ledger
S11 == x.target => x.verified
S12 == ~(x.source /\ x.target)
S13 == x.rollback => ~x.target
S14 == ~x.merge
L01 == <>(x.phase="pending")
L02 == (x.receipt /\ x.phase="written") ~> (x.phase="ack")
L03 == x.uncertain ~> x.checked
L04 == <>(x.served=1..N)
L05 == (x.checked /\ ~x.receipt) ~> (x.phase="retry")
L06 == (K>1 /\ M \in {5,7}) => <>(x.other=1)
===================================================================
