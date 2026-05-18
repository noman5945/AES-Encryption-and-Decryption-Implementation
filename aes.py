from subBox import SubstitutionBox
from mathTools import MathTools
class AES():
    #Tools initiate
    
    Substitution=SubstitutionBox()
    s_box=Substitution.getSubBox()
    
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

