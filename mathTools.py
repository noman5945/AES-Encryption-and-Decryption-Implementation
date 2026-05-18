class MathTools():
    
    MIX_COLUMN_MATRIX = [
        [2,3,1,1],
        [1,2,3,1],
        [1,1,2,3],
        [3,1,1,2]
    ]

    def __init__(self) -> None:
        pass

    """
        GF multiplication
        XOR instead of normal addition
        ex --> b0​=(2⋅a0​)⊕(3⋅a1​)⊕a2​⊕a3​
        3⋅x=(2⋅x)⊕x
    """ 

    def gmul_2(self, value: int) -> int:

        result = value << 1

        if value & 0x80:
            result ^= 0x1B

        return result & 0xFF

    """
    3⋅x=(2⋅x)⊕x
    """
    def gmul_3(self, value: int) -> int:
        # 3⋅x=(2⋅x)⊕x
        return self.gmul_2(value) ^ value

    """
    This is special type of multiplication
    """
    def matrixColumnMultiplication(self,column:list[int])->list[int]:
        b1,b2,b3,b4=column

        c1=self.gmul_2(b1)^self.gmul_3(b2)^b3^b4
        c2=b1^self.gmul_2(b2)^self.gmul_3(b3)^b4
        c3=b1^b2^self.gmul_2(b3)^self.gmul_3(b4)
        c4=self.gmul_3(b1)^b2^b3^self.gmul_2(b4)

        return [c1,c2,c3,c4]

