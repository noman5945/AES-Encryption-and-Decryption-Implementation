from old_versions.subBox import SubstitutionBox
from old_versions.mathTools import MathTools
class AES():
    #Tools initiate
    
    Substitution=SubstitutionBox()
    s_box=Substitution.getSubBox()
    s_inv_box=Substitution.getInvSubBox()
    
    mathTools=MathTools()

    def __init__(self) -> None:
        pass
    
    """
    Here we work on AES-128, meaning we deal with 128 bits(16 bytes) representation of plain text as 4x4 matrix

    """
    def convertPlainTextToMatrix(self,plainText:str)->list[list[int]]:
        # Convert plain text characters into byte(ASCII-Hex) representation 
        ascii_byte=plainText.encode("ascii")

        #Validate length
        if len(ascii_byte) != 16:
            raise ValueError("AES-128 requires exactly 16 bytes")
        
        #Convert to 4×4 matrix (COLUMN MAJOR)
        state = [[0 for _ in range(4)] for _ in range(4)]
        
        for i in range(16):
            row = i % 4
            col = i // 4
            state[row][col] = ascii_byte[i]

        return state
    
    """
    Encryption Methods
    """
    def substituteBytes(self,matrixBytes:list[list[int]])->list[list[int]]:
        for row in range(4):
            for col in range(4):
                current_byte = matrixBytes[row][col]

                substituted_byte = self.s_box[current_byte]

                matrixBytes[row][col] = substituted_byte
    
        return matrixBytes
    
    def shiftRows(self, state: list[list[int]]) -> list[list[int]]:

        shifted_state = [row[:] for row in state]

        for row in range(4):

            shift_amount = row

            shifted_state[row] = (
                shifted_state[row][shift_amount:]
                +
                shifted_state[row][:shift_amount]
            )

        return shifted_state

    def mixColumn(self,shiftedBytesMatrix:list[list[int]])->list[list[int]]:
        mixed_state=[row[:] for row in shiftedBytesMatrix]
        for col in range(4):
            current_column=[
                shiftedBytesMatrix[0][col],
                shiftedBytesMatrix[1][col],
                shiftedBytesMatrix[2][col],
                shiftedBytesMatrix[3][col],
            ]

            mixed_column=self.mathTools.matrixColumnMultiplication(current_column)

            for row in range(4):
                mixed_state[row][col]=mixed_column[row]
        
        return mixed_state
    
    def addRoundKey(self, state, round_key):

        result = [row[:] for row in state]

        for r in range(4):
            for c in range(4):
                result[r][c] ^= round_key[r][c]

        return result
    
    def encrypt(self):
        pass
    
    """
    Decrypt methods
    """
    def inverseSubBytes(
        self,
        state: list[list[int]]
    ) -> list[list[int]]:

        result = []

        for row in state:

            new_row = []

            for byte in row:

                new_row.append(
                    self.s_inv_box[byte]
                )

            result.append(new_row)

        return result
    
    def inverseShiftRows(
        self,
        state: list[list[int]]
    ) -> list[list[int]]:

        result = [row[:] for row in state]

        for row in range(4):

            result[row] = (
                state[row][-row:] +
                state[row][:-row]
            )

        return result
    
    def inverseMixColumns(
        self,
        state: list[list[int]]
    ) -> list[list[int]]:

        mixed_state = [row[:] for row in state]

        for col in range(4):

            current_column = [
                state[0][col],
                state[1][col],
                state[2][col],
                state[3][col]
            ]

            mixed_column = (
                self.mathTools
                .inverseMixSingleColumn(current_column)
            )

            for row in range(4):

                mixed_state[row][col] = mixed_column[row]

        return mixed_state

    # =========================================================
    # AES-128 FULL DECRYPTION PIPELINE
    # =========================================================

    def decrypt(
        self,
        encrypted_state: list[list[int]],
        round_keys: list[list[list[int]]]
    ) -> list[list[int]]:

        # Make copy
        state = [row[:] for row in encrypted_state]

        # =====================================================
        # STEP 1 — INITIAL ADD ROUND KEY
        # Uses LAST round key
        # =====================================================
        state = self.addRoundKey(
            state,
            round_keys[10]
        )

        # =====================================================
        # STEP 2 — MAIN DECRYPTION ROUNDS
        # Round 9 → 1
        # =====================================================
        for round_num in range(9, 0, -1):

            print(f"\nDECRYPT ROUND {round_num}")

            # ---------------------------------------------
            # Reverse ShiftRows
            # ---------------------------------------------
            state = self.inverseShiftRows(state)

            # ---------------------------------------------
            # Reverse SubBytes
            # ---------------------------------------------
            state = self.inverseSubBytes(state)

            # ---------------------------------------------
            # Add Round Key
            # ---------------------------------------------
            state = self.addRoundKey(
                state,
                round_keys[round_num]
            )

            # ---------------------------------------------
            # Reverse MixColumns
            # ---------------------------------------------
            state = self.inverseMixColumns(state)

            print(state)

        # =====================================================
        # STEP 3 — FINAL ROUND
        # NO inverseMixColumns
        # =====================================================
        print("\nFINAL DECRYPT ROUND")

        state = self.inverseShiftRows(state)

        state = self.inverseSubBytes(state)

        state = self.addRoundKey(
            state,
            round_keys[0]
        )

        return state
    
    
    def build_round_key(self,words):
        return [
            [words[0][0], words[1][0], words[2][0], words[3][0]],
            [words[0][1], words[1][1], words[2][1], words[3][1]],
            [words[0][2], words[1][2], words[2][2], words[3][2]],
            [words[0][3], words[1][3], words[2][3], words[3][3]],
        ]

