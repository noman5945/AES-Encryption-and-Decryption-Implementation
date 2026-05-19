class MathTools():
    
    MIX_COLUMN_MATRIX = [
        [2,3,1,1],
        [1,2,3,1],
        [1,1,2,3],
        [3,1,1,2]
    ]

    MIX_COLUMN_DECRYPTION_MATRIX=[
        [14,11,13,9],
        [9,14,11,13],
        [13,9,14,11],
        [11,13,9,14]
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
        return (self.gmul_2(value) ^ value)& 0xFF

    """
    This is special type of multiplication
    """
    def matrixColumnMultiplication(self,column:list[int])->list[int]:
        b1,b2,b3,b4=column

        c1=self.gmul_2(b1)^self.gmul_3(b2)^b3^b4
        c2=b1^self.gmul_2(b2)^self.gmul_3(b3)^b4
        c3=b1^b2^self.gmul_2(b3)^self.gmul_3(b4)
        c4=self.gmul_3(b1)^b2^b3^self.gmul_2(b4)

        return [c1 & 0xFF,c2 & 0xFF,c3 & 0xFF,c4 & 0xFF]
    
    """
    Special Inverse Matrix multiplication
    Multiply by 9
    9x=(8x)⊕x

    Multiply by 11
    11x=(8x)⊕(2x)⊕x

    Multiply by 13
    13x=(8x)⊕(4x)⊕x

    Multiply by 14
    14x=(8x)⊕(4x)⊕(2x)
    
    """
    """
    4x=2⋅(2x)
    """
    def gmul_4(self,x): 
        return (self.gmul_2(self.gmul_2(x))) & 0xFF
    
    """
    8x=2⋅(2⋅(2x))
    """
    def gmul_8(self,x):
        return (self.gmul_2(self.gmul_2(self.gmul_2(x)))) & 0xFF
    
    """
    Multiply by 9
    9x=(8x)⊕x
    """
    def gmul_9(self, value):

        return (self.gmul_8(value) ^ value) & 0xFF
    
    """
    Multiply by 11

    11x=(8x)⊕(2x)⊕x
    """
    def gmul_11(self, value):

        return (
            self.gmul_8(value) ^
            self.gmul_2(value) ^
            value
        )& 0xFF
    
    """
    Multiply by 13

    13x=(8x)⊕(4x)⊕x
    """
    def gmul_13(self, value):

        return (
            self.gmul_8(value) ^
            self.gmul_4(value) ^
            value
        )& 0xFF

    """
    Multiply by 14

    14x=(8x)⊕(4x)⊕(2x)
    """
    def gmul14(self, value):

        return (
            self.gmul_8(value) ^
            self.gmul_4(value) ^
            self.gmul_2(value)
        )& 0xFF
    
    """
        First output byte
        b0=(14⋅a0)⊕(11⋅a1)⊕(13⋅a2)⊕(9⋅a3)
        
        Second
        b1=(9⋅a0)⊕(14⋅a)⊕(11⋅a2)⊕(13⋅a3)

        Third
        b2=(13⋅a0)⊕(9⋅a1)⊕(14⋅a2)⊕(11⋅a3)

        Fourth
        b3=(11⋅a0)⊕(13⋅a1)⊕(9⋅a2)⊕(14⋅a3)

    """
    def inverseMixSingleColumn(
        self,
        column: list[int]
    ) -> list[int]:

        a0, a1, a2, a3 = column

        b0 = (
            self.gmul14(a0) ^
            self.gmul_11(a1) ^
            self.gmul_13(a2) ^
            self.gmul_9(a3)
        )

        b1 = (
            self.gmul_9(a0) ^
            self.gmul14(a1) ^
            self.gmul_11(a2) ^
            self.gmul_13(a3)
        )

        b2 = (
            self.gmul_13(a0) ^
            self.gmul_9(a1) ^
            self.gmul14(a2) ^
            self.gmul_11(a3)
        )

        b3 = (
            self.gmul_11(a0) ^
            self.gmul_13(a1) ^
            self.gmul_9(a2) ^
            self.gmul14(a3)
        )

        return [b0 & 0xFF, b1 & 0xFF, b2 & 0xFF, b3 & 0xFF]

