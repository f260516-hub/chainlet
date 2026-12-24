"""chainlet: a small but real blockchain, built from first principles."""
from .chain import BLOCK_REWARD, COIN, Block, Blockchain, Transaction, TxIn, TxOut, ValidationError, Wallet, coinbase
from .network import Network

__version__ = "1.0.0"
