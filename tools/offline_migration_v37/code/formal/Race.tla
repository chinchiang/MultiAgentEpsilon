---------------------------- MODULE Race ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS N,K,I,Limit
VARIABLES pc,gen,token,owner,seen,count,fault,late
v == <<pc,gen,token,owner,seen,count,fault,late>>
P == 1..N
L == 1..K
ledger(p) == IF p<=2 THEN 1 ELSE K
op(p) == IF p=2 THEN 1 ELSE p
Init == /\ pc=[p \in P |-> "waiting"]
        /\ gen=[k \in L |-> 1]
        /\ token=[p \in P |-> 1]
        /\ owner=[k \in L |-> 0]
        /\ seen=[k \in L |-> {}]
        /\ count=[k \in L |-> 0]
        /\ fault=0 /\ late=FALSE
Acquire(p,k) == /\ pc[p]="waiting" /\ owner[k]=0
                /\ owner'=[owner EXCEPT ![k]=p]
                /\ pc'=[pc EXCEPT ![p]="writing"]
                /\ token'=[token EXCEPT ![p]=gen[k]]
                /\ UNCHANGED <<gen,seen,count,fault,late>>
Commit(p,k) == /\ pc[p]="writing" /\ token[p]=gen[k]
               /\ pc'=[pc EXCEPT ![p]="written"]
               /\ seen'=[seen EXCEPT ![k]=@ \cup {op(p)}]
               /\ count'=[count EXCEPT ![k]=IF op(p) \in seen[k] THEN @ ELSE @+1]
               /\ late'=(late \/ token[p]#gen[k])
               /\ UNCHANGED <<gen,token,owner,fault>>
Ack(p,k) == /\ pc[p]="written"
            /\ owner'=[owner EXCEPT ![k]=0]
            /\ pc'=[pc EXCEPT ![p]="done"]
            /\ UNCHANGED <<gen,token,seen,count,fault,late>>
Lose(p) == /\ pc[p] \in {"writing","written"} /\ fault<Limit
           /\ pc'=[pc EXCEPT ![p]="unknown"]
           /\ fault'=fault+1
           /\ UNCHANGED <<gen,token,owner,seen,count,late>>
Recover(p,k) == /\ pc[p]="unknown"
                /\ gen'=[gen EXCEPT ![k]=@+1]
                /\ owner'=[owner EXCEPT ![k]=0]
                /\ pc'=[pc EXCEPT ![p]=IF op(p) \in seen[k] THEN "done" ELSE "waiting"]
                /\ UNCHANGED <<token,seen,count,fault,late>>
Step(p) == LET k == ledger(p) IN Acquire(p,k) \/ Commit(p,k) \/ Ack(p,k) \/ Lose(p) \/ Recover(p,k)
Complete == \A p \in P : pc[p]="done"
Next == (\E p \in P : Step(p)) \/ (Complete /\ UNCHANGED v)
Spec == Init /\ [][Next]_v /\ (\A p \in P : WF_v(Step(p)))
Safe == /\ ~late
        /\ \A k \in L : /\ count[k]=Cardinality(seen[k])
                        /\ seen[k] \subseteq {op(p): p \in {a \in P : ledger(a)=k}}
        /\ \A p \in P : /\ (pc[p] \in {"writing","written","unknown"}) => owner[ledger(p)]=p
                        /\ (pc[p]="done") => op(p) \in seen[ledger(p)]
Live == <>Complete
======================================================================
