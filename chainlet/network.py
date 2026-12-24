"""A simulated peer-to-peer network: several nodes, each with its own copy of the chain,
gossiping blocks with random delays. Shows forks forming and resolving by most work."""
import heapq
import random

from .chain import Blockchain, ValidationError


class Network:
    def __init__(self, n_nodes=4, latency=(0.5, 3.0), seed=0):
        self.random = random.Random(seed)
        self.nodes = [Blockchain() for _ in range(n_nodes)]
        self.latency = latency
        self.events = []  # (time, seq, node_index, block)
        self.seq = 0
        self.now = 0.0
        self.log = []

    def broadcast(self, origin, block):
        for i in range(len(self.nodes)):
            if i == origin:
                continue
            t = self.now + self.random.uniform(*self.latency)
            heapq.heappush(self.events, (t, self.seq, i, block)); self.seq += 1

    def mine(self, node_index, miner_address, at):
        self.advance(at)
        node = self.nodes[node_index]
        b = node.mine_block(miner_address, timestamp=1_700_000_000.0 + at)
        self.log.append((at, node_index, f"mined block {b.height} {b.hash[:10]}"))
        self.broadcast(node_index, b)
        return b

    def advance(self, until):
        while self.events and self.events[0][0] <= until:
            t, _, i, block = heapq.heappop(self.events)
            self.now = t
            before = self.nodes[i].tip
            try:
                result = self.nodes[i].add_block(block)
            except ValidationError as e:
                self.log.append((t, i, f"rejected block: {e}"))
                continue
            node = self.nodes[i]
            if node.tip != before and before not in {b.hash for b in node.chain()}:
                self.log.append((t, i, f"reorganised: abandoned block {node.blocks[before].height} {before[:10]} for the longer chain ending {node.tip[:10]}"))
            if result in ("tip", "side", "orphan"):
                self.broadcast(i, block)  # gossip onwards
        self.now = max(self.now, until)

    def settle(self):
        self.advance(self.now + 100)

    def agree(self):
        return len({n.tip for n in self.nodes}) == 1
